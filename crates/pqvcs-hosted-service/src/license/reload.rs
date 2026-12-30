//! Atomically swappable offline license gate handle for zero-downtime hot reload.
//!
//! A failed hot reload of a malformed, tampered, untrusted, or wrong-tenant
//! `license.txt` never replaces an active valid license and never relaxes
//! fail-closed enforcement on missing or expired licenses.

use std::path::Path;
use std::sync::{Arc, RwLock};

use pqvcs_kernel::crypto::PublicKey;
use pqvcs_server_foundation::time::TimeIntervalMs;
use pqvcs_server_hosted_runtime::hosted_scope::HostedOperation;

use super::{
    load_and_verify_license, load_and_verify_pinned_license, operation_requires_entitlement,
    pinned_vendor_issuer_keys, LicenseError, VerifiedApplianceLicense, MAX_EXTRA_QUOTA_KEY_LEN,
};

/// Service-admission license gate attached to [`crate::admission::ScopedServiceAdmission`].
///
/// Even when the license is `Missing` or `Invalid`, read-only audit inspection
/// and `export` remain permanently unlocked; enterprise write operations fail
/// closed with the underlying [`LicenseError`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LicenseGate {
    /// A cryptographically verified offline ML-DSA-87 license.
    Verified(VerifiedApplianceLicense),
    /// No license file was provided to the self-hosted appliance.
    Missing,
    /// License loading or cryptographic verification failed at startup.
    Invalid(LicenseError),
}

impl LicenseGate {
    /// Wraps a verified license.
    pub const fn verified(license: VerifiedApplianceLicense) -> Self {
        Self::Verified(license)
    }

    /// Constructs a fail-closed gate for a missing license.
    pub const fn missing() -> Self {
        Self::Missing
    }

    /// Constructs a fail-closed gate preserving the verification/load error.
    pub const fn invalid(error: LicenseError) -> Self {
        Self::Invalid(error)
    }

    /// Loads and cryptographically verifies a license file and issuer public
    /// key file from disk, returning `LicenseGate::Invalid` on failure so
    /// read-only audit and export paths remain available.
    pub fn load_from_files(license_path: &Path, issuer_key_path: &Path) -> Self {
        match load_and_verify_license(license_path, issuer_key_path) {
            Ok(verified) => Self::Verified(verified),
            Err(err) => Self::Invalid(err),
        }
    }

    /// Loads and cryptographically verifies a license file against the
    /// compiled-in Ordinality Labs ML-DSA-87 vendor root key set, returning
    /// `LicenseGate::Invalid` on failure so read-only audit and export paths
    /// remain permanently available.
    pub fn load_from_files_pinned(license_path: &Path, issuer_key_path: Option<&Path>) -> Self {
        let roots = pinned_vendor_issuer_keys();
        Self::load_from_files_with_roots(license_path, issuer_key_path, &roots)
    }

    /// Loads and cryptographically verifies a license file against an explicit
    /// set of pinned ML-DSA-87 issuer root keys.
    pub fn load_from_files_with_roots(
        license_path: &Path,
        issuer_key_path: Option<&Path>,
        pinned_roots: &[PublicKey],
    ) -> Self {
        match load_and_verify_pinned_license(license_path, issuer_key_path, pinned_roots) {
            Ok(verified) => Self::Verified(verified),
            Err(err) => Self::Invalid(err),
        }
    }

    /// Evaluates whether `operation` is permitted under this license gate.
    ///
    /// Permanently unlocked operations (`ExportEvidence`, `ReadAudit`,
    /// `ReadEvidence`, `ReadPolicy`) always return `Ok(())`.
    pub fn authorize_operation(
        &self,
        operation: HostedOperation,
        tenant_id: [u8; 16],
        trusted_time: TimeIntervalMs,
    ) -> Result<(), LicenseError> {
        let Some(required_entitlement) = operation_requires_entitlement(operation) else {
            return Ok(());
        };
        match self {
            Self::Verified(verified) => verified
                .authorize_entitlement_interval(Some(tenant_id), required_entitlement, trusted_time)
                .map(|_| ()),
            Self::Missing => Err(LicenseError::Missing),
            Self::Invalid(err) => Err(err.clone()),
        }
    }
}

/// Thread-safe, atomically swappable handle to a [`LicenseGate`].
#[derive(Debug, Clone)]
pub struct SharedLicenseGate {
    inner: Arc<RwLock<Arc<LicenseGate>>>,
}

impl SharedLicenseGate {
    /// Wraps an initial [`LicenseGate`].
    pub fn new(gate: LicenseGate) -> Self {
        Self {
            inner: Arc::new(RwLock::new(Arc::new(gate))),
        }
    }

    /// Returns a lock-free snapshot of the currently active [`LicenseGate`].
    pub fn snapshot(&self) -> Arc<LicenseGate> {
        self.inner
            .read()
            .map(|guard| Arc::clone(&guard))
            .unwrap_or_else(|poisoned| Arc::clone(&poisoned.into_inner()))
    }

    /// Atomically replaces the active [`LicenseGate`].
    pub fn replace(&self, gate: LicenseGate) {
        let next = Arc::new(gate);
        match self.inner.write() {
            Ok(mut guard) => *guard = next,
            Err(poisoned) => *poisoned.into_inner() = next,
        }
    }

    /// Validates a candidate offline license against an explicit issuer key file
    /// and atomically swaps it in on success.
    ///
    /// On any verification, tenant-mismatch, or tier failure, the previously
    /// active license gate remains untouched and the exact [`LicenseError`] is
    /// returned.
    pub fn reload_from_files(
        &self,
        license_path: &Path,
        issuer_key_path: &Path,
        expected_tenant: Option<[u8; 16]>,
    ) -> Result<VerifiedApplianceLicense, LicenseError> {
        let verified = load_and_verify_license(license_path, issuer_key_path)?;
        self.validate_and_swap(verified, expected_tenant)
    }

    /// Validates a candidate offline license against the compiled-in Ordinality
    /// Labs ML-DSA-87 vendor root key set and atomically swaps it in on success.
    pub fn reload_from_files_pinned(
        &self,
        license_path: &Path,
        issuer_key_path: Option<&Path>,
        expected_tenant: Option<[u8; 16]>,
    ) -> Result<VerifiedApplianceLicense, LicenseError> {
        let roots = pinned_vendor_issuer_keys();
        self.reload_from_files_with_roots(license_path, issuer_key_path, &roots, expected_tenant)
    }

    /// Validates a candidate offline license against an explicit set of pinned
    /// ML-DSA-87 issuer root keys and atomically swaps it in on success.
    pub fn reload_from_files_with_roots(
        &self,
        license_path: &Path,
        issuer_key_path: Option<&Path>,
        pinned_roots: &[PublicKey],
        expected_tenant: Option<[u8; 16]>,
    ) -> Result<VerifiedApplianceLicense, LicenseError> {
        let verified = load_and_verify_pinned_license(license_path, issuer_key_path, pinned_roots)?;
        self.validate_and_swap(verified, expected_tenant)
    }

    fn validate_and_swap(
        &self,
        verified: VerifiedApplianceLicense,
        expected_tenant: Option<[u8; 16]>,
    ) -> Result<VerifiedApplianceLicense, LicenseError> {
        if let Some(expected) = expected_tenant
            && verified.payload().tenant_id != expected
        {
            return Err(LicenseError::TenantMismatch);
        }
        if !verified.payload().tier.is_commercial_enterprise() {
            return Err(LicenseError::InsufficientTier(verified.payload().tier));
        }
        self.replace(LicenseGate::Verified(verified.clone()));
        Ok(verified)
    }
}

pub(super) fn is_valid_extra_quota_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= MAX_EXTRA_QUOTA_KEY_LEN
        && key
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

pub(super) fn parse_u64(text: &str, field: &'static str) -> Result<u64, LicenseError> {
    text.parse::<u64>()
        .map_err(|_| LicenseError::Malformed(field))
}

pub(super) fn decode_fixed_hex<const N: usize>(
    text: &str,
    field: &'static str,
) -> Result<[u8; N], LicenseError> {
    let bytes = hex::decode(text).map_err(|_| LicenseError::Malformed(field))?;
    bytes.try_into().map_err(|_| LicenseError::Malformed(field))
}
