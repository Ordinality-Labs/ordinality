//! Conditional strict PKCS#11 CKM_HSS production adapter (task 4.7).
//!
//! Construction requires a [`StrictProductionPermit`]. The sans-I/O core owns
//! request reconciliation, durable q accounting, exact returned-q and
//! remaining-count validation, post-sign verification, and fail-closed timeout
//! behavior; host hardware I/O is behind [`CkmHssBackend`].

use std::fmt;

use crate::root_operation_recovery::{
    BeginRootOperation, LeafBurnEvidence, RootBurnEvidenceVerifier, RootOperationError,
    RootOperationOutcome, RootOperationPolicy, RootOperationRecovery, RootQInventory,
};
use crate::strict_readiness::StrictProductionPermit;
use pqvcs_server_error::error::{BackendError, BackendErrorKind, RefusalReason, SignFailure};
use pqvcs_server_foundation::id::{Digest48, SignRequestId};
use pqvcs_server_foundation::seams::{AdapterKind, SeamAdapter};
use pqvcs_server_identity::sign::{
    Remaining, RootKeyType, RootSignerV2, SignPurpose, VerifiedPackage, VerifiedPackageParts,
};
use pqvcs_server_identity::strict_hss_l1::{
    verify_hss_l1, HssL1PublicKey, HssL1Signature, HSS_L1_LEAVES, HSS_L1_PUBLIC_KEY_LEN,
    HSS_L1_SIGNATURE_LEN, LMOTS_SHA256_N32_W8_TYPE, LMS_SHA256_M32_H15_TYPE,
};
use pqvcs_server_proofs::floor_custody::FloorStorageFs;

/// PKCS#11 mechanism type value for `CKM_HSS`.
pub const PKCS11_CKM_HSS: u64 = 0x0000_4033;
/// Fixed entries in PKCS#11 HSS parameter arrays.
pub const PKCS11_HSS_PARAMETER_LEVELS: usize = 8;

/// Exact mechanism parameter block admitted at the `CKM_HSS` boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pkcs11CkmHssParameters {
    /// Mechanism type; only `CKM_HSS` is admitted.
    pub mechanism: u64,
    /// Number of HSS levels.
    pub levels: u64,
    /// LMS type array.
    pub lm_types: [u64; PKCS11_HSS_PARAMETER_LEVELS],
    /// LM-OTS type array.
    pub lmots_types: [u64; PKCS11_HSS_PARAMETER_LEVELS],
}

impl Pkcs11CkmHssParameters {
    /// Exact strict M4 HSS L=1 parameter block.
    pub const fn strict_m4() -> Self {
        let mut lm_types = [0u64; PKCS11_HSS_PARAMETER_LEVELS];
        lm_types[0] = LMS_SHA256_M32_H15_TYPE as u64;
        let mut lmots_types = [0u64; PKCS11_HSS_PARAMETER_LEVELS];
        lmots_types[0] = LMOTS_SHA256_N32_W8_TYPE as u64;
        Self {
            mechanism: PKCS11_CKM_HSS,
            levels: 1,
            lm_types,
            lmots_types,
        }
    }

    /// Whether this is exactly the strict M4 block, with no hidden fallback.
    pub fn is_strict_m4(&self) -> bool {
        *self == Self::strict_m4()
    }
}

/// One typed signing dispatch across the host PKCS#11 boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CkmHssSignRequest {
    /// Idempotency request ID.
    pub request_id: SignRequestId,
    /// Typed root purpose.
    pub purpose: SignPurpose,
    /// Exact digest passed as the CKM_HSS message.
    pub digest48: Digest48,
    /// Durably reserved leaf.
    pub expected_q: u32,
    /// Exact mechanism parameter block.
    pub mechanism: Pkcs11CkmHssParameters,
}

/// A signature correlated across the host PKCS#11 boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CkmHssSignResponse {
    /// Correlated request ID.
    pub request_id: SignRequestId,
    /// Correlated purpose.
    pub purpose: SignPurpose,
    /// Correlated digest.
    pub digest48: Digest48,
    /// Leaf index parsed from the returned HSS signature.
    pub returned_q: u32,
    /// Token-reported `CKA_HSS_KEYS_REMAINING` after the operation.
    pub keys_remaining: u32,
    /// Exact strict HSS signature XDR.
    pub signature: [u8; HSS_L1_SIGNATURE_LEN],
}

/// Classification of one dispatch failure at the host driver boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CkmHssDispatchError {
    /// The host did not learn whether the token completed the operation.
    Timeout,
    /// The token definitively had no unused leaf for this operation.
    Exhausted,
    /// A definitive backend failure for which no leaf was consumed.
    Backend(BackendErrorKind),
}

/// Host PKCS#11 driver seam. Implementations perform hardware I/O and must use
/// single-part `CKM_HSS`, never export private state, and never independently
/// retry after timeout.
pub trait CkmHssBackend: SeamAdapter {
    /// Exact mechanism parameter block selected for the key object.
    fn mechanism_parameters(&mut self) -> Result<Pkcs11CkmHssParameters, BackendError>;
    /// Exact XDR public key of the admitted private-key object.
    fn public_key(&mut self) -> Result<[u8; HSS_L1_PUBLIC_KEY_LEN], BackendError>;
    /// Performs one single-part CKM_HSS signing dispatch.
    fn sign_ckm_hss(
        &mut self,
        request: CkmHssSignRequest,
    ) -> Result<CkmHssSignResponse, CkmHssDispatchError>;
    /// Retrieves the original response for an ambiguous request when the driver
    /// can prove correlation. `None` never authorizes redispatch.
    fn retrieve_ckm_hss(
        &mut self,
        _request_id: SignRequestId,
    ) -> Result<Option<CkmHssSignResponse>, BackendError> {
        Ok(None)
    }
}

/// Construction or reconciliation failure of the conditional strict adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StrictAdapterError {
    /// Driver selected a parameter block other than exact strict CKM_HSS L=1.
    MechanismMismatch,
    /// Driver returned a malformed strict public key.
    InvalidPublicKey,
    /// Driver public key does not derive the qualified physical root Key_ID.
    RootScopeMismatch,
    /// Backend interrogation failed before construction or retrieval.
    Backend(BackendErrorKind),
    /// Durable root-operation ledger failure.
    RootOperation(RootOperationError),
    /// No ambiguous operation is currently in flight.
    NoInFlightOperation,
    /// Retrieved response does not reconcile with the in-flight request.
    RetrievalMismatch,
}

impl StrictAdapterError {
    /// Stable machine-readable error code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::MechanismMismatch => "ERR_STRICT_ADAPTER_MECHANISM_MISMATCH",
            Self::InvalidPublicKey => "ERR_STRICT_ADAPTER_PUBLIC_KEY_INVALID",
            Self::RootScopeMismatch => "ERR_STRICT_ADAPTER_ROOT_SCOPE_MISMATCH",
            Self::Backend(kind) => kind.code(),
            Self::RootOperation(error) => error.code(),
            Self::NoInFlightOperation => "ERR_STRICT_ADAPTER_NOT_IN_FLIGHT",
            Self::RetrievalMismatch => "ERR_STRICT_ADAPTER_RETRIEVAL_MISMATCH",
        }
    }
}
impl fmt::Display for StrictAdapterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}
impl std::error::Error for StrictAdapterError {}
impl From<RootOperationError> for StrictAdapterError {
    fn from(value: RootOperationError) -> Self {
        Self::RootOperation(value)
    }
}

/// Computes the strict root Key_ID binding used by the durable ledger.
pub fn strict_hss_root_key_id(public_key: &[u8]) -> Result<[u8; 48], StrictAdapterError> {
    HssL1PublicKey::decode(public_key).map_err(|_| StrictAdapterError::InvalidPublicKey)?;
    let algorithm_len = u32::try_from(pqvcs_server_identity::logkeycert_v2::ROOT_ALG_HSS.len())
        .map_err(|_| StrictAdapterError::InvalidPublicKey)?;
    let key_len =
        u32::try_from(public_key.len()).map_err(|_| StrictAdapterError::InvalidPublicKey)?;
    let mut preimage = Vec::new();
    preimage.extend_from_slice(&algorithm_len.to_be_bytes());
    preimage.extend_from_slice(pqvcs_server_identity::logkeycert_v2::ROOT_ALG_HSS);
    preimage.extend_from_slice(&key_len.to_be_bytes());
    preimage.extend_from_slice(public_key);
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA384, &preimage);
    let mut out = [0u8; 48];
    out.copy_from_slice(digest.as_ref());
    Ok(out)
}

fn map_begin_error(error: RootOperationError) -> SignFailure {
    match error {
        RootOperationError::FinalLeafExhausted | RootOperationError::SuccessorReserveExhausted => {
            SignFailure::Exhausted
        }
        RootOperationError::ConflictingRequestId => {
            SignFailure::PolicyDenied(RefusalReason::ConflictingRequestId)
        }
        RootOperationError::UnreconciledInFlight => {
            SignFailure::PolicyDenied(RefusalReason::UnknownOutcomeRetry)
        }
        RootOperationError::InFlightConflict => {
            SignFailure::PolicyDenied(RefusalReason::InFlightConflict)
        }
        RootOperationError::NotRootPurpose => {
            SignFailure::PolicyDenied(RefusalReason::SignArbitraryPayload)
        }
        RootOperationError::Quarantined | RootOperationError::StrictAdmissionRequired => {
            SignFailure::PolicyDenied(RefusalReason::StrictHardwareRequired)
        }
        RootOperationError::Storage(_) => {
            SignFailure::BackendError(BackendError::new(BackendErrorKind::Unavailable))
        }
        RootOperationError::LedgerInconsistent(_)
        | RootOperationError::MalformedStoredRecord(_) => {
            SignFailure::BackendError(BackendError::new(BackendErrorKind::CorruptedState))
        }
        _ => SignFailure::BackendError(BackendError::new(BackendErrorKind::ProtocolViolation)),
    }
}

fn map_completion_error(error: RootOperationError) -> SignFailure {
    match error {
        RootOperationError::Storage(_) => SignFailure::UnknownOutcome,
        other => map_begin_error(other),
    }
}

/// Conditional strict production signer for one qualified HSS-L1 HSM key.
pub struct ConditionalStrictAdapter<S, B> {
    ledger: RootOperationRecovery<S>,
    backend: B,
    public_key: [u8; HSS_L1_PUBLIC_KEY_LEN],
    dispatch_count: u64,
}

impl<S: FloorStorageFs, B> fmt::Debug for ConditionalStrictAdapter<S, B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConditionalStrictAdapter")
            .field("dispatch_count", &self.dispatch_count)
            .field("in_flight", &self.ledger.in_flight().is_some())
            .finish_non_exhaustive()
    }
}

impl<S: FloorStorageFs, B: CkmHssBackend> ConditionalStrictAdapter<S, B> {
    /// Opens the adapter after strict production admission. Mechanism and
    /// public-key binding are checked before the durable ledger is opened.
    pub fn open(
        permit: StrictProductionPermit,
        storage: S,
        policy: RootOperationPolicy,
        mut backend: B,
    ) -> Result<Self, StrictAdapterError> {
        let mechanism = backend
            .mechanism_parameters()
            .map_err(|error| StrictAdapterError::Backend(error.kind()))?;
        if !mechanism.is_strict_m4() {
            return Err(StrictAdapterError::MechanismMismatch);
        }
        let public_key = backend
            .public_key()
            .map_err(|error| StrictAdapterError::Backend(error.kind()))?;
        let derived_root = strict_hss_root_key_id(&public_key)?;
        if &derived_root != permit.evidence().root() {
            return Err(StrictAdapterError::RootScopeMismatch);
        }
        let ledger = RootOperationRecovery::open_admitted(
            storage,
            derived_root,
            RootKeyType::HssL1,
            policy,
        )?;
        Ok(Self {
            ledger,
            backend,
            public_key,
            dispatch_count: 0,
        })
    }

    /// Number of hardware signing dispatches attempted by this adapter.
    pub const fn dispatch_count(&self) -> u64 {
        self.dispatch_count
    }
    /// Durable q inventory for the physical root.
    pub fn inventory(&self) -> Option<RootQInventory> {
        self.ledger.inventory()
    }

    /// Attempts retrieval and promotion of the original response for the one
    /// ambiguous in-flight operation. No response never authorizes redispatch.
    pub fn reconcile_retrieved(&mut self) -> Result<Option<VerifiedPackage>, StrictAdapterError> {
        let Some(request_id) = self.ledger.in_flight() else {
            return Err(StrictAdapterError::NoInFlightOperation);
        };
        let Some(response) = self
            .backend
            .retrieve_ckm_hss(request_id)
            .map_err(|error| StrictAdapterError::Backend(error.kind()))?
        else {
            return Ok(None);
        };
        if response.request_id != request_id {
            return Err(StrictAdapterError::RetrievalMismatch);
        }
        let package = self
            .package_from_response(response)
            .map_err(|_| StrictAdapterError::RetrievalMismatch)?;
        self.ledger
            .reconcile_retrieved(package.clone())
            .map_err(|error| match error {
                RootOperationError::ReturnedQMismatch
                | RootOperationError::InvalidResultPackage => StrictAdapterError::RetrievalMismatch,
                other => StrictAdapterError::RootOperation(other),
            })?;
        Ok(Some(package))
    }

    /// Burns the ambiguous leaf using externally qualified monotone evidence.
    pub fn reconcile_burned<V: RootBurnEvidenceVerifier>(
        &mut self,
        verifier: &V,
        evidence: LeafBurnEvidence,
    ) -> Result<(), StrictAdapterError> {
        Ok(self.ledger.reconcile_burned(verifier, evidence)?)
    }

    /// Permanently quarantines the physical root when ambiguity cannot resolve.
    pub fn quarantine_inflight(&mut self) -> Result<(), StrictAdapterError> {
        Ok(self.ledger.quarantine_inflight()?)
    }

    /// Returns the underlying storage adapter.
    pub fn into_storage(self) -> S {
        self.ledger.into_storage()
    }

    fn package_from_response(
        &self,
        response: CkmHssSignResponse,
    ) -> Result<VerifiedPackage, SignFailure> {
        let embedded_q = HssL1Signature::decode(&response.signature).map(|signature| signature.q());
        if response.returned_q >= HSS_L1_LEAVES
            || response.keys_remaining
                != HSS_L1_LEAVES
                    .saturating_sub(response.returned_q)
                    .saturating_sub(1)
            || embedded_q != Ok(response.returned_q)
            || verify_hss_l1(
                &self.public_key,
                response.digest48.as_bytes(),
                &response.signature,
            )
            .is_err()
        {
            return Err(SignFailure::BackendError(BackendError::new(
                BackendErrorKind::ProtocolViolation,
            )));
        }
        VerifiedPackage::new(VerifiedPackageParts {
            request_id: response.request_id,
            purpose: response.purpose,
            digest48: response.digest48,
            key_type: RootKeyType::HssL1,
            signature: response.signature.to_vec(),
            verification_key: self.public_key.to_vec(),
            one_time_index: Some(u64::from(response.returned_q)),
            remaining: Remaining::Count(u64::from(response.keys_remaining)),
        })
        .map_err(|_| {
            SignFailure::BackendError(BackendError::new(BackendErrorKind::ProtocolViolation))
        })
    }

    fn complete_backend_failure(
        &mut self,
        request_id: SignRequestId,
        kind: BackendErrorKind,
    ) -> SignFailure {
        match self.ledger.complete_definitive_failure(request_id, kind) {
            Ok(()) => SignFailure::BackendError(BackendError::new(kind)),
            Err(error) => map_completion_error(error),
        }
    }
}

impl<S: FloorStorageFs, B: CkmHssBackend + SeamAdapter> SeamAdapter
    for ConditionalStrictAdapter<S, B>
{
    const ADAPTER_KIND: AdapterKind = B::ADAPTER_KIND;
}

impl<S: FloorStorageFs, B: CkmHssBackend> RootSignerV2 for ConditionalStrictAdapter<S, B> {
    fn key_type(&self) -> RootKeyType {
        RootKeyType::HssL1
    }

    fn remaining(&self) -> Remaining {
        self.ledger
            .inventory()
            .map_or(Remaining::Count(0), |inventory| {
                Remaining::Count(u64::from(inventory.remaining))
            })
    }

    fn sign(
        &mut self,
        request_id: SignRequestId,
        purpose: SignPurpose,
        digest48: Digest48,
    ) -> Result<VerifiedPackage, SignFailure> {
        let begun = self
            .ledger
            .begin_operation(request_id, purpose, digest48)
            .map_err(map_begin_error)?;
        let intent = match begun {
            BeginRootOperation::Complete(outcome) => match *outcome {
                RootOperationOutcome::Success(package) => return Ok(*package),
                RootOperationOutcome::Exhausted => return Err(SignFailure::Exhausted),
                RootOperationOutcome::BackendError(kind) => {
                    return Err(SignFailure::BackendError(BackendError::new(kind)))
                }
                RootOperationOutcome::Burned { .. } => return Err(SignFailure::UnknownOutcome),
                RootOperationOutcome::Quarantined => {
                    return Err(SignFailure::PolicyDenied(
                        RefusalReason::StrictHardwareRequired,
                    ))
                }
            },
            BeginRootOperation::Dispatch(intent) => intent,
        };
        let Some(expected_q) = intent.reserved_q else {
            return Err(SignFailure::BackendError(BackendError::new(
                BackendErrorKind::ProtocolViolation,
            )));
        };
        self.dispatch_count = self.dispatch_count.saturating_add(1);
        let request = CkmHssSignRequest {
            request_id,
            purpose,
            digest48,
            expected_q,
            mechanism: Pkcs11CkmHssParameters::strict_m4(),
        };
        let response = match self.backend.sign_ckm_hss(request) {
            Ok(response) => response,
            Err(CkmHssDispatchError::Timeout) => return Err(SignFailure::UnknownOutcome),
            Err(CkmHssDispatchError::Exhausted) => {
                return Err(match self.ledger.complete_exhausted(request_id) {
                    Ok(()) => SignFailure::Exhausted,
                    Err(error) => map_completion_error(error),
                })
            }
            Err(CkmHssDispatchError::Backend(kind)) => {
                return Err(self.complete_backend_failure(request_id, kind))
            }
        };
        if response.request_id != request_id
            || response.purpose != purpose
            || response.digest48 != digest48
            || response.returned_q != expected_q
        {
            return Err(SignFailure::UnknownOutcome);
        }
        let package = self
            .package_from_response(response)
            .map_err(|_| SignFailure::UnknownOutcome)?;
        self.ledger
            .complete_success(request_id, package.clone())
            .map_err(map_completion_error)?;
        Ok(package)
    }
}

#[cfg(test)]
mod tests;
