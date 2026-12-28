//! Atomically swappable offline license gate handle for zero-downtime hot reload.
//!
//! A failed hot reload of a malformed, tampered, untrusted, or wrong-tenant
//! `license.txt` never replaces an active valid license and never relaxes
//! fail-closed enforcement on missing or expired licenses.

use std::path::Path;
use std::sync::{Arc, RwLock};

use pqvcs_kernel::crypto::PublicKey;

use super::{
    load_and_verify_license, load_and_verify_pinned_license, pinned_vendor_issuer_keys,
    LicenseError, LicenseGate, VerifiedApplianceLicense,
};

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
