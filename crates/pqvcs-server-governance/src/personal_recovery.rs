//! Personal recovery client transaction construction (M4 task 4.19).
//!
//! This module is the clean-client, sans-I/O half of personal recovery. It
//! builds the exact atomic `identity/v2` kind-8 payload and the detached
//! domain- and transaction-bound one-use signing challenges needed to redeem
//! a pre-established personal recovery capability. The offline recovery
//! secret never enters this API: callers receive canonical signing inputs,
//! sign them with independently held keys, and return only detached packages.
//!
//! There is deliberately no fallback constructor. If the pinned independent
//! credential is absent, if the only available recovery material overlaps an
//! ordinary device key, or if a fresh replacement credential is unavailable,
//! construction fails closed and the account remains read-only. Notice
//! delivery and notice acknowledgement are outside this module (task 4.34);
//! this module only binds an optionally supplied next notice key PoP into the
//! same atomic transaction.

use std::collections::BTreeSet;
use std::fmt;

use pqvcs_server_foundation::config::{Profile, ProfileSet};
use pqvcs_server_foundation::rec_codec::{
    put_b, put_u64, Ctx, Reader, RecordError, RecordErrorKind, SignedHeader,
};
use pqvcs_server_foundation::wire::{WireError, ALG_STRICT};
use pqvcs_server_identity::certificate_lifecycle::typed_key_ids;
use pqvcs_server_identity::endorsement::{
    encode_packages, EndorsementError, Package, Role, AUTH_INPUT_PREFIX,
};
use pqvcs_server_identity::hard_authorization::AcceptanceWindow;
use pqvcs_server_identity::identity_replay::ReplayedRecoveryState;
use pqvcs_server_identity::identity_v2::{
    decode, Clear, IdentityPin, IdentityV2, RecoveryRow, RecoverySuffix, Replacement, TAG,
};
use pqvcs_server_identity::recovery_authorization::RecoveryScope;
use pqvcs_server_identity::recovery_claim::{plan_redeem, ClaimError, RedeemPlan};

/// Exact independent client pins and replayed recovery state at one pre-state.
///
/// Every field must come from the client's confirmed enrollment pin and the
/// same replayed prefix. Supplying a convenient server-provided value instead
/// is outside the trust model; the builder merely refuses values that are not
/// internally exact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonalRecoveryPins {
    /// Authority domain.
    pub domain: [u8; 16],
    /// Authority journal log.
    pub journal: [u8; 16],
    /// Identity projection log.
    pub identity_log: [u8; 16],
    /// Account being recovered.
    pub account: [u8; 16],
    /// Exact old policy epoch.
    pub policy_epoch: u64,
    /// Exact prior journal-header digest.
    pub parent: [u8; 48],
    /// Exact digest of the prior signed policy payload.
    pub prior_policy: [u8; 48],
    /// Current recovery-policy digest.
    pub recovery_policy: [u8; 48],
    /// Projected recovery state for the same account and prefix.
    pub state: ReplayedRecoveryState,
}

impl PersonalRecoveryPins {
    /// Scope evidence that detached signatures must bind.
    pub fn recovery_scope(&self) -> RecoveryScope {
        RecoveryScope {
            domain: self.domain,
            journal: self.journal,
            identity_log: self.identity_log,
            policy_epoch: self.policy_epoch,
            parent: self.parent.to_vec(),
            prior_policy: self.prior_policy.to_vec(),
        }
    }
}

/// Complete client input for one personal recovery attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonalRecoveryInput {
    /// Independent pins and exact pre-state.
    pub pins: PersonalRecoveryPins,
    /// Final acceptance interval used for replacement-key validity.
    pub acceptance: AcceptanceWindow,
    /// Exact lineage disposition rows, canonically sorted.
    pub rows: Vec<RecoveryRow>,
    /// Exact stop-edge clears, canonically sorted.
    pub clears: Vec<Clear>,
    /// Optional fresh replacement device lineage and public key.
    pub replacement: Option<Replacement>,
    /// Fresh independent personal recovery typed public key.
    ///
    /// The matching secret must be generated and held off the ordinary device
    /// keystore by the caller. This field is public-key material only.
    pub next_recovery_typed_pk: Vec<u8>,
    /// Optional next independently controlled notice typed public key. An
    /// absent value encodes the empty notice key; delivery semantics are not
    /// represented here.
    pub next_notice_typed_pk: Option<Vec<u8>>,
}

/// One detached one-use recovery challenge to sign.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryChallengeInput {
    /// Detached signature role.
    pub role: Role,
    /// Typed Key_ID of the required signer.
    pub signer: [u8; 48],
    /// Signature algorithm identifier required for the package.
    pub algorithm: Vec<u8>,
    /// Exact bytes to sign. They bind the signer header, domain, journal,
    /// identity log, policy epoch, event type, identity tag, role, signer,
    /// complete transaction payload and prior policy.
    pub signing_input: Vec<u8>,
}

/// A validated unsigned recovery transaction and its required challenges.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonalRecoveryChallenge {
    /// Canonical complete `identity/v2` transaction bytes.
    pub subject_payload: Vec<u8>,
    /// The same bytes decoded by the strict identity decoder.
    pub transaction: IdentityV2,
    /// Atomic redemption plan validated against the exact pre-state.
    pub redemption_plan: RedeemPlan,
    /// Exact scope the verifier must see in every recovered signature witness.
    pub scope: RecoveryScope,
    /// Required detached signing challenges, unique by `(role, signer)`.
    pub challenges: Vec<RecoveryChallengeInput>,
    /// Consumed old personal recovery Key_ID.
    pub consumed_recovery_key: [u8; 48],
    /// Fresh next personal recovery Key_ID.
    pub next_recovery_key: [u8; 48],
    /// Replacement device Key_ID when present.
    pub replacement_key: Option<[u8; 48]>,
    /// Next notice Key_ID when present.
    pub next_notice_key: Option<[u8; 48]>,
}

/// A transaction plus the complete canonical detached package list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonalRecoverySubmission {
    /// The unsigned challenge whose exact payload is signed.
    pub challenge: PersonalRecoveryChallenge,
    /// Complete canonical packages sorted by `(role, signer)`.
    pub packages: Vec<Package>,
    /// Canonical `L(package)` encoding.
    pub encoded_packages: Vec<u8>,
}

/// Exact personal recovery client refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PersonalRecoveryError {
    /// The final acceptance interval is inverted.
    InvalidWindow,
    /// The replayed account has no pinned independent personal credential.
    LostFactorsReadOnly,
    /// A typed public key is malformed or uses an unknown algorithm.
    MalformedTypedKey,
    /// Recovery material overlaps an ordinary device or successor factor.
    OrdinaryDeviceFallback,
    /// The next personal credential is absent, reused or overlapping.
    NonFreshRecoveryCredential,
    /// Two independent factors overlap by whole key or composite component.
    OverlappingRecoveryFactor,
    /// Exact installed lineage/stop state rejected the recovery claim.
    Redemption(ClaimError),
    /// Canonical wire encoding or strict decode failed.
    Wire(WireError),
    /// Canonical record encoding failed.
    Record(RecordError),
    /// Package-list canonical encoding failed.
    Endorsement(EndorsementError),
    /// A required detached package is absent.
    MissingPackage {
        /// Missing role.
        role: Role,
        /// Required signer.
        signer: [u8; 48],
    },
    /// A package names a role/signer that is not part of this recovery.
    UnexpectedPackage {
        /// Unexpected role.
        role: Role,
        /// Unexpected signer.
        signer: [u8; 48],
    },
    /// A package duplicates another package for the same role and signer.
    DuplicatePackage {
        /// Duplicated role.
        role: Role,
        /// Duplicated signer.
        signer: [u8; 48],
    },
    /// A package's algorithm does not match the required signer key.
    PackageKeyMismatch {
        /// Package role.
        role: Role,
        /// Package signer.
        signer: [u8; 48],
    },
}

impl fmt::Display for PersonalRecoveryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWindow => write!(f, "invalid recovery acceptance window"),
            Self::LostFactorsReadOnly => {
                write!(
                    f,
                    "independent recovery factors are lost; account remains read-only"
                )
            }
            Self::MalformedTypedKey => write!(f, "malformed typed public key"),
            Self::OrdinaryDeviceFallback => {
                write!(
                    f,
                    "ordinary device material cannot substitute for recovery authority"
                )
            }
            Self::NonFreshRecoveryCredential => write!(f, "non-fresh personal recovery credential"),
            Self::OverlappingRecoveryFactor => write!(f, "overlapping recovery factors"),
            Self::Redemption(error) => write!(f, "recovery redemption refused: {error}"),
            Self::Wire(error) => write!(f, "recovery wire failure: {error}"),
            Self::Record(error) => write!(f, "recovery record failure: {error}"),
            Self::Endorsement(error) => write!(f, "recovery endorsement failure: {error}"),
            Self::MissingPackage { role, signer } => {
                write!(
                    f,
                    "missing package role {} signer {}",
                    role.code(),
                    hex(signer)
                )
            }
            Self::UnexpectedPackage { role, signer } => {
                write!(
                    f,
                    "unexpected package role {} signer {}",
                    role.code(),
                    hex(signer)
                )
            }
            Self::DuplicatePackage { role, signer } => {
                write!(
                    f,
                    "duplicate package role {} signer {}",
                    role.code(),
                    hex(signer)
                )
            }
            Self::PackageKeyMismatch { role, signer } => {
                write!(
                    f,
                    "package key mismatch role {} signer {}",
                    role.code(),
                    hex(signer)
                )
            }
        }
    }
}

impl std::error::Error for PersonalRecoveryError {}

impl From<WireError> for PersonalRecoveryError {
    fn from(error: WireError) -> Self {
        Self::Wire(error)
    }
}

impl From<RecordError> for PersonalRecoveryError {
    fn from(error: RecordError) -> Self {
        Self::Record(error)
    }
}

impl From<EndorsementError> for PersonalRecoveryError {
    fn from(error: EndorsementError) -> Self {
        Self::Endorsement(error)
    }
}

fn hex(bytes: &[u8; 48]) -> String {
    pqvcs_server_foundation::id::hex_lower(bytes)
}

struct KeyMaterial {
    algorithm: Vec<u8>,
    key_id: [u8; 48],
    components: Vec<[u8; 48]>,
    profile: Profile,
}

fn key_material(typed_pk: &[u8]) -> Result<KeyMaterial, PersonalRecoveryError> {
    let malformed =
        || PersonalRecoveryError::Record(RecordError::new(RecordErrorKind::Malformed, 0));
    let mut reader = Reader::new(typed_pk);
    let algorithm = reader.b().map_err(|_| malformed())?.bytes.to_vec();
    let public = reader.b().map_err(|_| malformed())?.bytes.to_vec();
    reader.finish().map_err(|_| malformed())?;
    let (key_id, components) =
        typed_key_ids(&algorithm, &public).map_err(|_| PersonalRecoveryError::MalformedTypedKey)?;
    let profile = if algorithm == ALG_STRICT {
        Profile::Strict
    } else {
        Profile::Default
    };
    Ok(KeyMaterial {
        algorithm,
        key_id,
        components,
        profile,
    })
}

fn overlaps(left: &KeyMaterial, right: &KeyMaterial) -> bool {
    left.key_id == right.key_id
        || left
            .components
            .iter()
            .any(|component| right.components.contains(component))
}

fn check_independent(
    recovery: &KeyMaterial,
    replacement: Option<&KeyMaterial>,
    notice: Option<&KeyMaterial>,
) -> Result<(), PersonalRecoveryError> {
    for other in replacement.into_iter().chain(notice) {
        if overlaps(recovery, other) {
            return Err(PersonalRecoveryError::OverlappingRecoveryFactor);
        }
    }
    if let (Some(replacement), Some(notice)) = (replacement, notice) {
        if overlaps(replacement, notice) {
            return Err(PersonalRecoveryError::OverlappingRecoveryFactor);
        }
    }
    Ok(())
}

fn push_d(out: &mut Vec<u8>, value: &[u8; 16]) -> Result<(), RecordError> {
    put_b(out, value)
}

fn push_k(out: &mut Vec<u8>, value: &[u8; 48]) -> Result<(), RecordError> {
    put_b(out, value)
}

fn encode_header(key: &KeyMaterial) -> Result<Vec<u8>, RecordError> {
    let header = SignedHeader {
        profile: key.profile,
        algorithm: key.algorithm.clone(),
        key_ids: key.components.clone(),
        profile_offset: 0,
    };
    let mut out = Vec::new();
    header.encode(&mut out)?;
    Ok(out)
}

fn encode_subject(
    pins: &PersonalRecoveryPins,
    header: &[u8],
    suffix_bytes: &[u8],
    next_recovery_typed_pk: &[u8],
) -> Result<Vec<u8>, RecordError> {
    let mut out = TAG.to_vec();
    out.extend_from_slice(header);
    push_d(&mut out, &pins.domain)?;
    push_d(&mut out, &pins.identity_log)?;
    push_d(&mut out, &pins.account)?;
    push_d(&mut out, &[0; 16])?;
    put_u64(&mut out, pins.policy_epoch);
    put_u64(&mut out, 8);
    put_u64(&mut out, 2);
    put_u64(&mut out, 0);
    push_k(&mut out, &[0; 48])?;
    put_b(&mut out, &[])?;
    put_u64(&mut out, 0);
    put_u64(&mut out, 0);
    put_u64(&mut out, 0);
    put_b(&mut out, &[])?;
    put_b(&mut out, next_recovery_typed_pk)?;
    out.extend_from_slice(suffix_bytes);
    out.push(0);
    pqvcs_server_foundation::rec_codec::check_record_size(&out)?;
    Ok(out)
}

fn challenge_input(
    pins: &PersonalRecoveryPins,
    header: &[u8],
    role: Role,
    signer: [u8; 48],
    subject: &[u8],
) -> Result<Vec<u8>, RecordError> {
    let ctx = Ctx {
        domain: pins.domain,
        journal: pins.journal,
        repo: None,
        target_log: pins.identity_log,
        policy_epoch: pins.policy_epoch,
    };
    let mut out = AUTH_INPUT_PREFIX.to_vec();
    out.extend_from_slice(header);
    ctx.encode(&mut out)?;
    put_u64(&mut out, 1);
    put_b(&mut out, TAG)?;
    put_u64(&mut out, role.code());
    put_b(&mut out, &signer)?;
    put_b(&mut out, subject)?;
    put_b(&mut out, &pins.prior_policy)?;
    Ok(out)
}

fn push_challenge(
    challenges: &mut Vec<RecoveryChallengeInput>,
    pins: &PersonalRecoveryPins,
    header: &[u8],
    key: &KeyMaterial,
    role: Role,
    subject: &[u8],
) -> Result<(), PersonalRecoveryError> {
    let input = challenge_input(pins, header, role, key.key_id, subject)?;
    challenges.push(RecoveryChallengeInput {
        role,
        signer: key.key_id,
        algorithm: key.algorithm.clone(),
        signing_input: input,
    });
    Ok(())
}

/// Builds the one-use personal recovery transaction and detached challenges.
///
/// The old credential signs both the primary subject role and the independent
/// current-recovery role. Those are distinct one-use challenges over the same
/// immutable transaction. The fresh personal credential, replacement device
/// and optional notice key each prove possession in their own roles. No
/// ordinary-device-only signing path exists in this builder.
pub fn build_personal_recovery(
    input: PersonalRecoveryInput,
) -> Result<PersonalRecoveryChallenge, PersonalRecoveryError> {
    if input.acceptance.lower_ms > input.acceptance.upper_ms {
        return Err(PersonalRecoveryError::InvalidWindow);
    }
    let pins = input.pins;
    let credential = pins
        .state
        .personal_credential
        .clone()
        .ok_or(PersonalRecoveryError::LostFactorsReadOnly)?;
    let old = key_material(&credential)?;
    let new = key_material(&input.next_recovery_typed_pk)?;
    if pins.state.used_keys.contains(&old.key_id) {
        return Err(PersonalRecoveryError::OrdinaryDeviceFallback);
    }
    if pins.state.used_keys.contains(&new.key_id) || overlaps(&old, &new) {
        return Err(PersonalRecoveryError::NonFreshRecoveryCredential);
    }

    let replacement_key = input
        .replacement
        .as_ref()
        .map(|replacement| key_material(&replacement.typed_pk))
        .transpose()?;
    let notice_key = input
        .next_notice_typed_pk
        .as_deref()
        .map(key_material)
        .transpose()?;
    check_independent(&old, replacement_key.as_ref(), notice_key.as_ref())?;
    check_independent(&new, replacement_key.as_ref(), notice_key.as_ref())?;
    if let Some(replacement) = replacement_key.as_ref() {
        if pins.state.used_keys.contains(&replacement.key_id) {
            return Err(PersonalRecoveryError::NonFreshRecoveryCredential);
        }
    }

    let suffix = RecoverySuffix {
        counter: pins.state.counter,
        current_recovery_policy: pins.recovery_policy,
        credential_owner: pins.account,
        rows: input.rows,
        replacement: input.replacement,
        clears: input.clears,
        next_notice_pk: input.next_notice_typed_pk.clone().unwrap_or_default(),
    };
    let redemption_plan = plan_redeem(&pins.state.as_installed(), &suffix)
        .map_err(PersonalRecoveryError::Redemption)?;
    let suffix_bytes = pqvcs_server_identity::recovery_claim::encode_suffix(&suffix)?;
    if let Some(replacement) = suffix.replacement.as_ref() {
        if replacement.not_before_ms > input.acceptance.lower_ms
            || input.acceptance.upper_ms >= replacement.not_after_ms
        {
            return Err(PersonalRecoveryError::InvalidWindow);
        }
    }

    let header = encode_header(&old)?;
    let subject_payload =
        encode_subject(&pins, &header, &suffix_bytes, &input.next_recovery_typed_pk)?;
    let pin = IdentityPin {
        domain: pins.domain,
        identity_log: pins.identity_log,
        expected_generation: Some(0),
    };
    let transaction = decode(&subject_payload, &ProfileSet::all(), &pin)?;

    let mut challenges = Vec::new();
    push_challenge(
        &mut challenges,
        &pins,
        &header,
        &old,
        Role::OriginalSubject,
        &subject_payload,
    )?;
    push_challenge(
        &mut challenges,
        &pins,
        &header,
        &old,
        Role::CurrentRecovery,
        &subject_payload,
    )?;
    let new_header = encode_header(&new)?;
    push_challenge(
        &mut challenges,
        &pins,
        &new_header,
        &new,
        Role::NewRecoveryPop,
        &subject_payload,
    )?;
    if let Some(replacement) = replacement_key.as_ref() {
        let replacement_header = encode_header(replacement)?;
        push_challenge(
            &mut challenges,
            &pins,
            &replacement_header,
            replacement,
            Role::SubjectPop,
            &subject_payload,
        )?;
    }
    if let Some(notice) = notice_key.as_ref() {
        let notice_header = encode_header(notice)?;
        push_challenge(
            &mut challenges,
            &pins,
            &notice_header,
            notice,
            Role::NewNoticePop,
            &subject_payload,
        )?;
    }

    Ok(PersonalRecoveryChallenge {
        subject_payload,
        transaction,
        redemption_plan,
        scope: pins.recovery_scope(),
        challenges,
        consumed_recovery_key: old.key_id,
        next_recovery_key: new.key_id,
        replacement_key: replacement_key.map(|key| key.key_id),
        next_notice_key: notice_key.map(|key| key.key_id),
    })
}

impl PersonalRecoveryChallenge {
    /// Binds a complete set of detached packages to this exact challenge.
    ///
    /// This check is structural, not cryptographic verification: it proves the
    /// package list has exactly the required roles, signers and algorithms, in
    /// canonical order after sorting. The transport verifier must verify each
    /// signature over [`RecoveryChallengeInput::signing_input`] before admission.
    pub fn bind_packages(
        &self,
        packages: &[Package],
    ) -> Result<PersonalRecoverySubmission, PersonalRecoveryError> {
        let required: BTreeSet<(Role, [u8; 48])> = self
            .challenges
            .iter()
            .map(|challenge| (challenge.role, challenge.signer))
            .collect();
        let mut seen = BTreeSet::new();
        for package in packages {
            let signer = package.signer.to_array();
            let key = (package.role, signer);
            if !required.contains(&key) {
                return Err(PersonalRecoveryError::UnexpectedPackage {
                    role: package.role,
                    signer,
                });
            }
            if !seen.insert(key) {
                return Err(PersonalRecoveryError::DuplicatePackage {
                    role: package.role,
                    signer,
                });
            }
            let challenge = self
                .challenges
                .iter()
                .find(|challenge| challenge.role == package.role && challenge.signer == signer)
                .ok_or(PersonalRecoveryError::UnexpectedPackage {
                    role: package.role,
                    signer,
                })?;
            if package.sig_alg != challenge.algorithm {
                return Err(PersonalRecoveryError::PackageKeyMismatch {
                    role: package.role,
                    signer,
                });
            }
        }
        for (role, signer) in required {
            if !seen.contains(&(role, signer)) {
                return Err(PersonalRecoveryError::MissingPackage { role, signer });
            }
        }
        let mut sorted = packages.to_vec();
        sorted.sort_by_key(|package| (package.role.code(), package.signer.to_array()));
        let encoded = encode_packages(&sorted)?;
        Ok(PersonalRecoverySubmission {
            challenge: self.clone(),
            packages: sorted,
            encoded_packages: encoded,
        })
    }
}

#[cfg(test)]
mod tests;
