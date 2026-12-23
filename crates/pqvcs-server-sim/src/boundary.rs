//! Real-adapter boundary simulation.
//!
//! The wrapper models the ordering required of production hardware adapters:
//! configuration and strict-hardware policy are checked before any signing
//! dispatch crosses into the adapter. Its counters let tests prove that a
//! refusal happened before dispatch rather than merely after it.

use pqvcs_server_error::error::{RefusalReason, SignFailure};
use pqvcs_server_foundation::id::{Digest48, SignRequestId};
use pqvcs_server_foundation::seams::{AdapterKind, SeamAdapter};
use pqvcs_server_identity::sign::{
    CheckpointStatement, LandReceipt, LogSigner, Remaining, RootKeyType, RootSignerV2, SignPurpose,
    VerifiedPackage,
};

/// Hardware backing attested by a real adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum HardwareAttestation {
    /// Strict hardware-backed key custody was attested.
    StrictHardware,
    /// Hardware exists but does not meet the strict profile.
    NonStrictHardware,
}

/// Policy applied before a real signing adapter may be entered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RealAdapterPolicy {
    require_strict_hardware: bool,
}

impl RealAdapterPolicy {
    /// Strict hardware is mandatory.
    pub const fn require_strict_hardware() -> Self {
        Self {
            require_strict_hardware: true,
        }
    }

    /// Strict hardware is not mandatory. This exists for development adapters
    /// and tests; production policy chooses the strict constructor explicitly.
    pub const fn allow_nonstrict_for_development() -> Self {
        Self {
            require_strict_hardware: false,
        }
    }

    /// Whether strict hardware is mandatory.
    pub const fn requires_strict_hardware(self) -> bool {
        self.require_strict_hardware
    }
}

/// Configuration admitted at the boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdapterConfiguration {
    attestation: HardwareAttestation,
}

impl AdapterConfiguration {
    /// Wraps an attestation.
    pub const fn new(attestation: HardwareAttestation) -> Self {
        Self { attestation }
    }

    /// Hardware attestation.
    pub const fn attestation(self) -> HardwareAttestation {
        self.attestation
    }
}

/// Boundary wrapper around a root or log signing adapter.
///
/// `T` is type-checked against the exact same core traits as the simulator.
/// The wrapper itself has no independent signing behavior.
#[derive(Debug, Clone)]
pub struct RealAdapterBoundary<T> {
    inner: T,
    policy: RealAdapterPolicy,
    configuration: Option<AdapterConfiguration>,
    admitted_dispatches: u64,
}

impl<T> RealAdapterBoundary<T> {
    /// Creates an unconfigured boundary. Every signing request is refused
    /// before dispatch until [`Self::configure`] succeeds.
    pub const fn unconfigured(inner: T, policy: RealAdapterPolicy) -> Self {
        Self {
            inner,
            policy,
            configuration: None,
            admitted_dispatches: 0,
        }
    }

    /// Creates a configured boundary.
    pub const fn configured(
        inner: T,
        policy: RealAdapterPolicy,
        configuration: AdapterConfiguration,
    ) -> Self {
        Self {
            inner,
            policy,
            configuration: Some(configuration),
            admitted_dispatches: 0,
        }
    }

    /// Supplies adapter configuration after construction.
    pub fn configure(&mut self, configuration: AdapterConfiguration) {
        self.configuration = Some(configuration);
    }

    /// Current configuration, if any.
    pub const fn configuration(&self) -> Option<AdapterConfiguration> {
        self.configuration
    }

    /// Number of requests admitted to the wrapped adapter.
    pub const fn admitted_dispatches(&self) -> u64 {
        self.admitted_dispatches
    }

    /// Borrows the wrapped adapter.
    pub const fn inner(&self) -> &T {
        &self.inner
    }

    /// Mutably borrows the wrapped adapter for configuration that does not
    /// bypass this boundary's dispatch checks.
    pub fn inner_mut(&mut self) -> &mut T {
        &mut self.inner
    }

    /// Consumes the boundary and returns the adapter.
    pub fn into_inner(self) -> T {
        self.inner
    }

    fn admit(&mut self) -> Result<(), SignFailure> {
        let Some(configuration) = self.configuration else {
            return Err(SignFailure::PolicyDenied(
                RefusalReason::UnconfiguredAdapter,
            ));
        };
        if self.policy.requires_strict_hardware()
            && configuration.attestation() != HardwareAttestation::StrictHardware
        {
            return Err(SignFailure::PolicyDenied(
                RefusalReason::StrictHardwareRequired,
            ));
        }
        self.admitted_dispatches = self.admitted_dispatches.saturating_add(1);
        Ok(())
    }
}

impl<T: SeamAdapter> SeamAdapter for RealAdapterBoundary<T> {
    const ADAPTER_KIND: AdapterKind = T::ADAPTER_KIND;
}

impl<T: RootSignerV2> RootSignerV2 for RealAdapterBoundary<T> {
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
        self.admit()?;
        self.inner.sign(request_id, purpose, digest48)
    }
}

impl<T: LogSigner> LogSigner for RealAdapterBoundary<T> {
    fn sign_checkpoint(
        &mut self,
        request_id: SignRequestId,
        checkpoint: CheckpointStatement,
    ) -> Result<VerifiedPackage, SignFailure> {
        self.admit()?;
        self.inner.sign_checkpoint(request_id, checkpoint)
    }

    fn sign_land_receipt(
        &mut self,
        request_id: SignRequestId,
        receipt: LandReceipt,
    ) -> Result<VerifiedPackage, SignFailure> {
        self.admit()?;
        self.inner.sign_land_receipt(request_id, receipt)
    }
}
