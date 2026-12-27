//! Strict signing readiness guard (task 4.6).
//!
//! Strict public-key verification and strict production signing are different
//! capabilities. [`verify_strict_public_chain`] proves only that public
//! certificate bytes verify under the pure, verification-only HSS-L1 chain. It
//! never implies that the host may create production signing state. Production
//! admission is a separate fail-closed decision in
//! [`admit_strict_production_signing`]: software and composite paths are not
//! strict production signing, the exact admitted HSM mechanism is
//! PKCS#11 v3.2 `CKM_HSS` with one LMS tree, and every hardware, firmware,
//! mechanism, no-clone/rollback and DF-04 laboratory dimension must be
//! independently approved by the injected verifier.
//!
//! The guard is sans-I/O. Evidence is represented by commitments and the
//! qualification decision is injected; core code never infers vendor or
//! laboratory qualification from counters, configuration strings, or the fact
//! that a public strict signature verifies.

use std::fmt;

use crate::root_operation_recovery::{
    RootOperationError, RootOperationPolicy, RootOperationRecovery,
};
use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::id::Digest48;
use pqvcs_server_identity::sign::RootKeyType;
use pqvcs_server_identity::strict_cert_fixtures::{
    verify_strict_certificate_package, StrictCertFixtureError, VerifiedStrictCertificate,
};
use pqvcs_server_proofs_custody::floor_custody::FloorStorageFs;

/// HSM signing mechanism admitted for strict production signing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum StrictHsmMechanism {
    /// PKCS#11 v3.2 `CKM_HSS` restricted to HSS `L=1` with the strict M4
    /// LMS/LM-OTS parameter pair.
    Pkcs11V32CkmHssL1,
    /// Any other mechanism, including negotiated, aliased, multi-tree, XMSS or
    /// otherwise unsupported HSS-like mechanisms.
    Unsupported,
}

/// Commitments to externally held strict production qualification evidence.
///
/// The digests are evidence commitments, not keys or secret material. The
/// injected verifier is responsible for comparing them with approved exact
/// artifacts. `root` is the physical public-root fingerprint used as the
/// durable operation-ledger namespace, after all driver and slot aliases have
/// been resolved by the adapter boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StrictProductionEvidence {
    root: [u8; 48],
    hardware_attestation: Digest48,
    firmware_attestation: Digest48,
    mechanism: StrictHsmMechanism,
    no_clone_rollback_evidence: Digest48,
    df04_lab_transcript: Digest48,
}

impl StrictProductionEvidence {
    /// Bundles the exact evidence commitments for one physical strict root.
    pub const fn new(
        root: [u8; 48],
        hardware_attestation: Digest48,
        firmware_attestation: Digest48,
        mechanism: StrictHsmMechanism,
        no_clone_rollback_evidence: Digest48,
        df04_lab_transcript: Digest48,
    ) -> Self {
        Self {
            root,
            hardware_attestation,
            firmware_attestation,
            mechanism,
            no_clone_rollback_evidence,
            df04_lab_transcript,
        }
    }

    /// Physical public-root fingerprint after alias resolution.
    pub const fn root(&self) -> &[u8; 48] {
        &self.root
    }

    /// Commitment to the selected hardware attestation.
    pub const fn hardware_attestation(&self) -> Digest48 {
        self.hardware_attestation
    }

    /// Commitment to the selected firmware attestation.
    pub const fn firmware_attestation(&self) -> Digest48 {
        self.firmware_attestation
    }

    /// Requested signing mechanism.
    pub const fn mechanism(&self) -> StrictHsmMechanism {
        self.mechanism
    }

    /// Commitment to no-clone and non-rollback evidence.
    pub const fn no_clone_rollback_evidence(&self) -> Digest48 {
        self.no_clone_rollback_evidence
    }

    /// Commitment to the DF-04 laboratory transcript.
    pub const fn df04_lab_transcript(&self) -> Digest48 {
        self.df04_lab_transcript
    }
}

/// Candidate strict production signing path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StrictSigningPath {
    /// Hardware-backed strict HSS signing with qualification evidence.
    Hsm(Box<StrictProductionEvidence>),
    /// Software custody of a stateful strict key. This is never production
    /// strict signing under Requirement 6.5.
    Software,
    /// Composite KMS/on-prem custody. It may be a default non-strict path, but
    /// it must never receive a strict production badge.
    Composite,
}

/// Approval for one independent qualification dimension.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum StrictQualificationApproval {
    /// The injected verifier approved the exact evidence commitment.
    Approved,
    /// Required evidence is absent.
    Absent,
    /// Evidence exists but the injected verifier refuses it.
    Refused,
}

/// Complete independent qualification verdict for strict production signing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StrictProductionQualification {
    hardware: StrictQualificationApproval,
    firmware: StrictQualificationApproval,
    mechanism: StrictQualificationApproval,
    no_clone_rollback: StrictQualificationApproval,
    df04_lab_transcript: StrictQualificationApproval,
}

impl StrictProductionQualification {
    /// Constructs a complete verdict. Each dimension is independent so one
    /// approval cannot mask a missing or refused dimension.
    pub const fn new(
        hardware: StrictQualificationApproval,
        firmware: StrictQualificationApproval,
        mechanism: StrictQualificationApproval,
        no_clone_rollback: StrictQualificationApproval,
        df04_lab_transcript: StrictQualificationApproval,
    ) -> Self {
        Self {
            hardware,
            firmware,
            mechanism,
            no_clone_rollback,
            df04_lab_transcript,
        }
    }

    /// Hardware approval dimension.
    pub const fn hardware(&self) -> StrictQualificationApproval {
        self.hardware
    }

    /// Firmware approval dimension.
    pub const fn firmware(&self) -> StrictQualificationApproval {
        self.firmware
    }

    /// Mechanism qualification dimension.
    pub const fn mechanism(&self) -> StrictQualificationApproval {
        self.mechanism
    }

    /// No-clone/non-rollback evidence dimension.
    pub const fn no_clone_rollback(&self) -> StrictQualificationApproval {
        self.no_clone_rollback
    }

    /// DF-04 laboratory-transcript dimension.
    pub const fn df04_lab_transcript(&self) -> StrictQualificationApproval {
        self.df04_lab_transcript
    }
}

/// Injected strict qualification authority.
///
/// Implementations compare the evidence commitments with externally approved
/// hardware, firmware, mechanism, non-rollback and DF-04 laboratory artifacts.
/// Core code deliberately does not encode a vendor list or infer approval.
pub trait StrictProductionQualificationVerifier {
    /// Evaluates all qualification dimensions for `evidence`.
    fn qualify_strict_production(
        &self,
        evidence: &StrictProductionEvidence,
    ) -> StrictProductionQualification;
}

/// Verified strict public certificate-chain evidence.
///
/// This is a verification-only capability token. It has no conversion into
/// [`StrictProductionPermit`], preventing a verified public strict chain from
/// being represented as qualified production signing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedStrictPublicChain {
    certificate: VerifiedStrictCertificate,
}

impl VerifiedStrictPublicChain {
    /// Independently verified certificate package evidence.
    pub const fn certificate(&self) -> &VerifiedStrictCertificate {
        &self.certificate
    }
}

/// Capability token for qualified strict production signing.
///
/// The constructor is private. The token is issued only after every
/// qualification dimension is approved and is required before the guarded
/// root-operation ledger constructor is entered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StrictProductionPermit {
    evidence: StrictProductionEvidence,
}

impl StrictProductionPermit {
    /// Evidence for which production admission was granted.
    pub const fn evidence(&self) -> &StrictProductionEvidence {
        &self.evidence
    }
}

/// Exact strict-readiness failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StrictReadinessError {
    /// Strict public certificate-chain verification failed.
    StrictCertificate(StrictCertFixtureError),
    /// The certificate's advertised log Key_ID does not match its public key.
    CertificateKeyIdMismatch,
    /// Software custody was offered as strict production signing.
    SoftwareStrictProductionSigning,
    /// Composite custody was offered as strict production signing.
    CompositeStrictProductionSigning,
    /// The requested HSM mechanism is not exact PKCS#11 v3.2 CKM_HSS L=1.
    UnsupportedHsmMechanism,
    /// No qualification verifier was configured, so admission must fail closed.
    QualificationVerifierUnavailable,
    /// Hardware evidence is absent or refused.
    HardwareNotApproved,
    /// Firmware evidence is absent or refused.
    FirmwareNotApproved,
    /// Mechanism evidence is absent or refused.
    MechanismNotApproved,
    /// No-clone/non-rollback evidence is absent or refused.
    NoCloneRollbackNotApproved,
    /// DF-04 laboratory transcript evidence is absent or refused.
    Df04LabTranscriptNotApproved,
    /// The durable root-operation namespace does not match the qualified root.
    RootScopeMismatch,
    /// The guarded durable operation ledger failed.
    RootOperation(RootOperationError),
}

impl StrictReadinessError {
    /// Stable machine-readable error code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::StrictCertificate(_) => "ERR_STRICT_PUBLIC_CHAIN_VERIFICATION",
            Self::CertificateKeyIdMismatch => "ERR_STRICT_PUBLIC_CHAIN_KEY_ID_MISMATCH",
            Self::SoftwareStrictProductionSigning => "ERR_STRICT_PRODUCTION_SOFTWARE_SIGNING",
            Self::CompositeStrictProductionSigning => "ERR_STRICT_PRODUCTION_COMPOSITE_SIGNING",
            Self::UnsupportedHsmMechanism => "ERR_STRICT_HSM_MECHANISM_UNSUPPORTED",
            Self::QualificationVerifierUnavailable => {
                "ERR_STRICT_QUALIFICATION_VERIFIER_UNAVAILABLE"
            }
            Self::HardwareNotApproved => "ERR_STRICT_HSM_HARDWARE_NOT_APPROVED",
            Self::FirmwareNotApproved => "ERR_STRICT_HSM_FIRMWARE_NOT_APPROVED",
            Self::MechanismNotApproved => "ERR_STRICT_HSM_MECHANISM_NOT_APPROVED",
            Self::NoCloneRollbackNotApproved => "ERR_STRICT_NO_CLONE_ROLLBACK_NOT_APPROVED",
            Self::Df04LabTranscriptNotApproved => "ERR_STRICT_DF04_TRANSCRIPT_NOT_APPROVED",
            Self::RootScopeMismatch => "ERR_STRICT_ROOT_SCOPE_MISMATCH",
            Self::RootOperation(error) => error.code(),
        }
    }
}

impl fmt::Display for StrictReadinessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StrictCertificate(error) => write!(f, "{}: {error}", self.code()),
            Self::RootOperation(error) => write!(f, "{}: {error}", self.code()),
            _ => f.write_str(self.code()),
        }
    }
}

impl std::error::Error for StrictReadinessError {}

impl From<RootOperationError> for StrictReadinessError {
    fn from(value: RootOperationError) -> Self {
        Self::RootOperation(value)
    }
}

/// Verifies strict public certificate-chain bytes without creating or
/// authorizing any production signing capability.
pub fn verify_strict_public_chain(
    package_bytes: &[u8],
    root_public_key: &[u8],
    enabled: &ProfileSet,
) -> Result<VerifiedStrictPublicChain, StrictReadinessError> {
    let certificate = verify_strict_certificate_package(package_bytes, root_public_key, enabled)
        .map_err(StrictReadinessError::StrictCertificate)?;
    validate_strict_log_key_id(&certificate.certificate)?;
    Ok(VerifiedStrictPublicChain { certificate })
}

#[doc(hidden)]
pub fn validate_strict_log_key_id(
    certificate: &pqvcs_server_identity::logkeycert_v2::LogKeyCertV2,
) -> Result<(), StrictReadinessError> {
    let (log_key_id, _) = pqvcs_server_identity::certificate_lifecycle::typed_key_ids(
        &certificate.log_key_alg,
        &certificate.log_key,
    )
    .map_err(|_| StrictReadinessError::CertificateKeyIdMismatch)?;
    if log_key_id == certificate.log_key_id {
        Ok(())
    } else {
        Err(StrictReadinessError::CertificateKeyIdMismatch)
    }
}

/// Admits a strict production signing path before any signer or durable
/// operation state is created.
///
/// Evaluation order is fail-closed and deterministic: non-HSM paths and
/// unsupported mechanisms are refused locally; a missing verifier is refused;
/// then the independent dimensions are checked in hardware, firmware,
/// mechanism, no-clone/rollback, DF-04 order.
pub fn admit_strict_production_signing<V>(
    path: StrictSigningPath,
    verifier: Option<&V>,
) -> Result<StrictProductionPermit, StrictReadinessError>
where
    V: StrictProductionQualificationVerifier + ?Sized,
{
    let evidence = match path {
        StrictSigningPath::Hsm(evidence) => *evidence,
        StrictSigningPath::Software => {
            return Err(StrictReadinessError::SoftwareStrictProductionSigning);
        }
        StrictSigningPath::Composite => {
            return Err(StrictReadinessError::CompositeStrictProductionSigning);
        }
    };
    if evidence.mechanism() != StrictHsmMechanism::Pkcs11V32CkmHssL1 {
        return Err(StrictReadinessError::UnsupportedHsmMechanism);
    }
    let Some(verifier) = verifier else {
        return Err(StrictReadinessError::QualificationVerifierUnavailable);
    };
    let qualification = verifier.qualify_strict_production(&evidence);
    if qualification.hardware() != StrictQualificationApproval::Approved {
        return Err(StrictReadinessError::HardwareNotApproved);
    }
    if qualification.firmware() != StrictQualificationApproval::Approved {
        return Err(StrictReadinessError::FirmwareNotApproved);
    }
    if qualification.mechanism() != StrictQualificationApproval::Approved {
        return Err(StrictReadinessError::MechanismNotApproved);
    }
    if qualification.no_clone_rollback() != StrictQualificationApproval::Approved {
        return Err(StrictReadinessError::NoCloneRollbackNotApproved);
    }
    if qualification.df04_lab_transcript() != StrictQualificationApproval::Approved {
        return Err(StrictReadinessError::Df04LabTranscriptNotApproved);
    }
    Ok(StrictProductionPermit { evidence })
}

/// Opens the durable HSS-L1 root-operation ledger only after strict
/// production admission succeeds for the same physical root.
///
/// The readiness check runs before `RootOperationRecovery::open` is entered.
/// Consequently, a refusal performs no ledger metadata read and creates no
/// intent, result or head state. The ledger itself remains responsible for
/// durable q accounting after it is admitted.
pub fn open_strict_root_operation_recovery<S, V>(
    path: StrictSigningPath,
    verifier: Option<&V>,
    storage: S,
    root: [u8; 48],
    policy: RootOperationPolicy,
) -> Result<RootOperationRecovery<S>, StrictReadinessError>
where
    S: FloorStorageFs,
    V: StrictProductionQualificationVerifier + ?Sized,
{
    let permit = admit_strict_production_signing(path, verifier)?;
    if permit.evidence().root() != &root {
        return Err(StrictReadinessError::RootScopeMismatch);
    }
    Ok(RootOperationRecovery::open_admitted(
        storage,
        root,
        RootKeyType::HssL1,
        policy,
    )?)
}
