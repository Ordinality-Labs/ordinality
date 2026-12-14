//! Deterministic simulated signing adapters.
//!
//! Signature bytes here are reproducibility artifacts, not cryptography. They
//! let reducer and state-machine tests compare bytes without giving production
//! code a software substitute for a strict signing backend.

use std::fmt;

use pqvcs_server_core::{
    AdapterKind, BackendError, BackendErrorKind, CheckpointStatement, Digest48, DomainError,
    IdempotentLogSigner, IdempotentRootSigner, LandReceipt, LogSigner, LogSignerBackend,
    RefusalReason, Remaining, RootKeyType, RootSignerBackend, RootSignerV2, SeamAdapter,
    SignFailure, SignPurpose, SignRequestId, TypedRootKey, VerifiedPackage, VerifiedPackageParts,
    MAX_VERIFICATION_KEY_BYTES,
};

const SIM_SIGNATURE_LEN: usize = 64;
const SIM_VERIFICATION_KEY_LEN: usize = 64;
const MAX_SIM_LABEL_LEN: usize = 1024;

fn splitmix64(input: u64) -> u64 {
    let mut z = input.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

fn mix_bytes(mut state: u64, bytes: &[u8]) -> u64 {
    state = splitmix64(state ^ (bytes.len() as u64));
    for byte in bytes {
        state = splitmix64(state ^ u64::from(*byte));
    }
    state
}

fn mix_parts(parts: &[&[u8]]) -> u64 {
    let mut state = 0x5355_4c41_5449_4f4e; // "SULATION"-ish simulation marker.
    for part in parts {
        state = mix_bytes(state, part);
    }
    state
}

fn expand_deterministic(seed: u64, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut counter = 0u64;
    while out.len() < len {
        let block = splitmix64(seed ^ counter);
        out.extend_from_slice(&block.to_be_bytes());
        counter = counter.wrapping_add(1);
    }
    out.truncate(len);
    out
}

fn key_type_bytes(key_type: RootKeyType) -> &'static [u8] {
    match key_type {
        RootKeyType::Composite => b"composite",
        RootKeyType::HssL1 => b"hss-l1",
    }
}

fn simulated_verification_key(label: &[u8]) -> Vec<u8> {
    expand_deterministic(
        mix_parts(&[b"pqvcs-server-sim-verification-key-v1", label]),
        SIM_VERIFICATION_KEY_LEN,
    )
}

fn simulated_signature(
    key_mix: u64,
    key_type: RootKeyType,
    request_id: SignRequestId,
    purpose: SignPurpose,
    digest48: Digest48,
    payload: &[u8],
    one_time_index: Option<u64>,
) -> Vec<u8> {
    let index_bytes = one_time_index.unwrap_or(0).to_be_bytes();
    let seed = mix_parts(&[
        b"pqvcs-server-sim-signature-v1",
        &key_mix.to_be_bytes(),
        key_type_bytes(key_type),
        request_id.as_bytes(),
        purpose.id(),
        digest48.as_bytes(),
        payload,
        &index_bytes,
    ]);
    expand_deterministic(seed, SIM_SIGNATURE_LEN)
}

/// Scripted signing outcome for deterministic negative tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SimSignScript {
    /// Produce a well-formed simulated verified package.
    Succeed,
    /// Report key exhaustion without consuming state.
    Exhausted,
    /// Report an uncertain outcome after consuming any limited signature state.
    UnknownOutcome,
    /// Report a deterministic backend error without consuming state.
    BackendError(BackendError),
    /// Report a deterministic backend policy denial without consuming state.
    PolicyDenied(RefusalReason),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct StatefulKey {
    remaining: Remaining,
    used: u64,
}

impl StatefulKey {
    fn consume(&mut self) -> Result<Option<u64>, SignFailure> {
        if let Remaining::Count(count) = self.remaining {
            if count == 0 {
                return Err(SignFailure::Exhausted);
            }
            self.remaining = Remaining::Count(count.saturating_sub(1));
        }
        let index = self.used;
        self.used =
            self.used
                .checked_add(1)
                .ok_or(SignFailure::BackendError(BackendError::new(
                    BackendErrorKind::CapacityExceeded,
                )))?;
        Ok(Some(index))
    }
}

/// Backend behind [`SimRootSignerV2`]. It is public so tests can type-check
/// the exact core backend trait as well as the wrapped signer trait.
pub struct SimRootBackend {
    key_type: RootKeyType,
    key_mix: u64,
    verification_key: Vec<u8>,
    state: StatefulKey,
    script: SimSignScript,
    dispatch_count: u64,
}

impl fmt::Debug for SimRootBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SimRootBackend")
            .field("key_type", &self.key_type)
            .field("state", &self.state)
            .field("script", &self.script)
            .field("dispatch_count", &self.dispatch_count)
            .finish_non_exhaustive()
    }
}

impl SimRootBackend {
    fn new(
        key: &TypedRootKey,
        key_label: &[u8],
        remaining: Remaining,
    ) -> Result<Self, DomainError> {
        if key_label.is_empty() || key_label.len() > MAX_SIM_LABEL_LEN {
            return Err(DomainError::refused(RefusalReason::MalformedInput));
        }
        let secret_mix = match key {
            TypedRootKey::Composite(secret) => {
                mix_bytes(0x434f_4d50_4f53_4954, secret.expose_secret())
            }
            TypedRootKey::HssL1(secret) => mix_bytes(0x4853_534c_3100_0000, secret.expose_secret()),
        };
        let verification_key = simulated_verification_key(key_label);
        if verification_key.len() > MAX_VERIFICATION_KEY_BYTES {
            return Err(DomainError::refused(RefusalReason::InvalidSignaturePackage));
        }
        Ok(Self {
            key_type: key.key_type(),
            key_mix: secret_mix,
            verification_key,
            state: StatefulKey { remaining, used: 0 },
            script: SimSignScript::Succeed,
            dispatch_count: 0,
        })
    }

    /// Number of backend dispatches. Idempotency tests compare this before
    /// and after repeated requests.
    pub fn dispatch_count(&self) -> u64 {
        self.dispatch_count
    }

    /// Current script.
    pub fn script(&self) -> SimSignScript {
        self.script
    }

    /// Replaces the script.
    pub fn set_script(&mut self, script: SimSignScript) {
        self.script = script;
    }

    fn scripted_pre_dispatch(&mut self) -> Option<Result<(), SignFailure>> {
        match self.script {
            SimSignScript::Succeed => None,
            SimSignScript::Exhausted => Some(Err(SignFailure::Exhausted)),
            SimSignScript::BackendError(error) => Some(Err(SignFailure::BackendError(error))),
            SimSignScript::PolicyDenied(reason) => Some(Err(SignFailure::PolicyDenied(reason))),
            SimSignScript::UnknownOutcome => {
                let outcome = self.state.consume().map(|_| ());
                Some(match outcome {
                    Ok(()) => Err(SignFailure::UnknownOutcome),
                    Err(failure) => Err(failure),
                })
            }
        }
    }

    fn produce(
        &mut self,
        request_id: SignRequestId,
        purpose: SignPurpose,
        digest48: Digest48,
    ) -> Result<VerifiedPackage, SignFailure> {
        self.dispatch_count = self.dispatch_count.saturating_add(1);
        if let Some(result) = self.scripted_pre_dispatch() {
            result?;
        }
        let index = self.state.consume()?;
        let one_time_index = match self.key_type {
            RootKeyType::Composite => None,
            RootKeyType::HssL1 => index,
        };
        let signature = simulated_signature(
            self.key_mix,
            self.key_type,
            request_id,
            purpose,
            digest48,
            digest48.as_bytes(),
            one_time_index,
        );
        VerifiedPackage::new(VerifiedPackageParts {
            request_id,
            purpose,
            digest48,
            key_type: self.key_type,
            signature,
            verification_key: self.verification_key.clone(),
            one_time_index,
            remaining: self.state.remaining,
        })
        .map_err(|_| {
            SignFailure::BackendError(BackendError::new(BackendErrorKind::ProtocolViolation))
        })
    }
}

impl SeamAdapter for SimRootBackend {
    const ADAPTER_KIND: AdapterKind = AdapterKind::Simulation;
}

impl RootSignerBackend for SimRootBackend {
    fn key_type(&self) -> RootKeyType {
        self.key_type
    }

    fn remaining(&self) -> Remaining {
        self.state.remaining
    }

    fn dispatch_sign(
        &mut self,
        request_id: SignRequestId,
        purpose: SignPurpose,
        digest48: Digest48,
    ) -> Result<VerifiedPackage, SignFailure> {
        self.produce(request_id, purpose, digest48)
    }
}

/// Deterministic root signer implementing the exact [`RootSignerV2`] boundary.
#[derive(Debug)]
pub struct SimRootSignerV2 {
    inner: IdempotentRootSigner<SimRootBackend>,
}

impl SimRootSignerV2 {
    /// Creates a signer from typed key material. The material is mixed into a
    /// simulation-only key seed and then dropped through its zeroizing wrapper;
    /// the simulator does not retain raw secret bytes.
    pub fn new(
        key: TypedRootKey,
        key_label: &[u8],
        remaining: Remaining,
    ) -> Result<Self, DomainError> {
        let backend = SimRootBackend::new(&key, key_label, remaining)?;
        drop(key);
        Ok(Self {
            inner: IdempotentRootSigner::with_default_capacity(backend),
        })
    }

    /// Dispatch count of the underlying backend.
    pub fn dispatch_count(&self) -> u64 {
        self.inner.backend().dispatch_count()
    }

    /// Replaces the deterministic outcome script.
    pub fn set_script(&mut self, script: SimSignScript) {
        self.inner.backend_mut().set_script(script);
    }

    /// Current script.
    pub fn script(&self) -> SimSignScript {
        self.inner.backend().script()
    }

    /// Number of idempotency journal entries.
    pub fn journal_len(&self) -> usize {
        self.inner.journal_len()
    }
}

impl SeamAdapter for SimRootSignerV2 {
    const ADAPTER_KIND: AdapterKind = AdapterKind::Simulation;
}

impl RootSignerV2 for SimRootSignerV2 {
    fn key_type(&self) -> RootKeyType {
        self.inner.key_type()
    }

    fn remaining(&self) -> Remaining {
        self.inner.remaining()
    }

    fn sign(
        &mut self,
        request_id: SignRequestId,
        purpose: SignPurpose,
        digest48: Digest48,
    ) -> Result<VerifiedPackage, SignFailure> {
        self.inner.sign(request_id, purpose, digest48)
    }
}

/// Backend behind [`SimLogSigner`], public for exact trait type-checking.
pub struct SimLogBackend {
    key_type: RootKeyType,
    key_mix: u64,
    verification_key: Vec<u8>,
    state: StatefulKey,
    script: SimSignScript,
    dispatch_count: u64,
}

impl fmt::Debug for SimLogBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SimLogBackend")
            .field("key_type", &self.key_type)
            .field("state", &self.state)
            .field("script", &self.script)
            .field("dispatch_count", &self.dispatch_count)
            .finish_non_exhaustive()
    }
}

impl SimLogBackend {
    fn new(key_label: &[u8], remaining: Remaining) -> Result<Self, DomainError> {
        if key_label.is_empty() || key_label.len() > MAX_SIM_LABEL_LEN {
            return Err(DomainError::refused(RefusalReason::MalformedInput));
        }
        Ok(Self {
            key_type: RootKeyType::Composite,
            key_mix: mix_bytes(0x4c4f_4700_0000_0000, key_label),
            verification_key: simulated_verification_key(key_label),
            state: StatefulKey { remaining, used: 0 },
            script: SimSignScript::Succeed,
            dispatch_count: 0,
        })
    }

    /// Number of backend dispatches.
    pub fn dispatch_count(&self) -> u64 {
        self.dispatch_count
    }

    /// Current script.
    pub fn script(&self) -> SimSignScript {
        self.script
    }

    /// Replaces the script.
    pub fn set_script(&mut self, script: SimSignScript) {
        self.script = script;
    }

    fn scripted_pre_dispatch(&mut self) -> Option<Result<(), SignFailure>> {
        match self.script {
            SimSignScript::Succeed => None,
            SimSignScript::Exhausted => Some(Err(SignFailure::Exhausted)),
            SimSignScript::BackendError(error) => Some(Err(SignFailure::BackendError(error))),
            SimSignScript::PolicyDenied(reason) => Some(Err(SignFailure::PolicyDenied(reason))),
            SimSignScript::UnknownOutcome => {
                let outcome = self.state.consume().map(|_| ());
                Some(match outcome {
                    Ok(()) => Err(SignFailure::UnknownOutcome),
                    Err(failure) => Err(failure),
                })
            }
        }
    }

    fn produce(
        &mut self,
        request_id: SignRequestId,
        purpose: SignPurpose,
        digest48: Digest48,
        payload: &[u8],
    ) -> Result<VerifiedPackage, SignFailure> {
        self.dispatch_count = self.dispatch_count.saturating_add(1);
        if let Some(result) = self.scripted_pre_dispatch() {
            result?;
        }
        let index = self.state.consume()?;
        let one_time_index = match self.key_type {
            RootKeyType::Composite => None,
            RootKeyType::HssL1 => index,
        };
        let signature = simulated_signature(
            self.key_mix,
            self.key_type,
            request_id,
            purpose,
            digest48,
            payload,
            one_time_index,
        );
        VerifiedPackage::new(VerifiedPackageParts {
            request_id,
            purpose,
            digest48,
            key_type: self.key_type,
            signature,
            verification_key: self.verification_key.clone(),
            one_time_index,
            remaining: self.state.remaining,
        })
        .map_err(|_| {
            SignFailure::BackendError(BackendError::new(BackendErrorKind::ProtocolViolation))
        })
    }
}

impl SeamAdapter for SimLogBackend {
    const ADAPTER_KIND: AdapterKind = AdapterKind::Simulation;
}

impl LogSignerBackend for SimLogBackend {
    fn dispatch_checkpoint(
        &mut self,
        request_id: SignRequestId,
        checkpoint: CheckpointStatement,
    ) -> Result<VerifiedPackage, SignFailure> {
        let payload = checkpoint.canonical_bytes().map_err(|_| {
            SignFailure::BackendError(BackendError::new(BackendErrorKind::ProtocolViolation))
        })?;
        self.produce(
            request_id,
            SignPurpose::Checkpoint,
            checkpoint.root_hash(),
            &payload,
        )
    }

    fn dispatch_land_receipt(
        &mut self,
        request_id: SignRequestId,
        receipt: LandReceipt,
    ) -> Result<VerifiedPackage, SignFailure> {
        let payload = receipt.canonical_bytes().map_err(|_| {
            SignFailure::BackendError(BackendError::new(BackendErrorKind::ProtocolViolation))
        })?;
        self.produce(
            request_id,
            SignPurpose::LandReceipt,
            receipt.envelope_hash(),
            &payload,
        )
    }

    fn remaining(&self) -> Remaining {
        self.state.remaining
    }

    fn key_type(&self) -> RootKeyType {
        self.key_type
    }
}

/// Deterministic log signer implementing the exact [`LogSigner`] boundary.
#[derive(Debug)]
pub struct SimLogSigner {
    inner: IdempotentLogSigner<SimLogBackend>,
}

impl SimLogSigner {
    /// Creates a deterministic composite log signer. The label is public test
    /// data, not secret key material.
    pub fn new(key_label: &[u8], remaining: Remaining) -> Result<Self, DomainError> {
        Ok(Self {
            inner: IdempotentLogSigner::with_default_capacity(SimLogBackend::new(
                key_label, remaining,
            )?),
        })
    }

    /// Dispatch count of the underlying backend.
    pub fn dispatch_count(&self) -> u64 {
        self.inner.backend().dispatch_count()
    }

    /// Replaces the deterministic outcome script.
    pub fn set_script(&mut self, script: SimSignScript) {
        self.inner.backend_mut().set_script(script);
    }

    /// Current script.
    pub fn script(&self) -> SimSignScript {
        self.inner.backend().script()
    }

    /// Number of idempotency journal entries.
    pub fn journal_len(&self) -> usize {
        self.inner.journal_len()
    }

    /// Signatures remaining in the simulated state.
    pub fn remaining(&self) -> Remaining {
        self.inner.backend().remaining()
    }
}

impl SeamAdapter for SimLogSigner {
    const ADAPTER_KIND: AdapterKind = AdapterKind::Simulation;
}

impl LogSigner for SimLogSigner {
    fn sign_checkpoint(
        &mut self,
        request_id: SignRequestId,
        checkpoint: CheckpointStatement,
    ) -> Result<VerifiedPackage, SignFailure> {
        self.inner.sign_checkpoint(request_id, checkpoint)
    }

    fn sign_land_receipt(
        &mut self,
        request_id: SignRequestId,
        receipt: LandReceipt,
    ) -> Result<VerifiedPackage, SignFailure> {
        self.inner.sign_land_receipt(request_id, receipt)
    }
}
