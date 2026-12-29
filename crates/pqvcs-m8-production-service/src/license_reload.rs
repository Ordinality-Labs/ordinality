//! Zero-downtime `license.txt` hot-reload configuration and background watcher handle.

use std::fs;
use std::path::PathBuf;
use std::thread;

use pqvcs_hosted_net::CancellationToken;
use pqvcs_hosted_service::license::{pinned_vendor_issuer_keys, LicenseError, SharedLicenseGate};
use pqvcs_kernel::crypto::PublicKey;
use pqvcs_server_proofs::change_proof::sha384;

/// Configuration for zero-downtime `license.txt` hot reload in `ConfigReloader`.
pub(crate) struct LicenseReloadConfig {
    pub(crate) shared_gate: SharedLicenseGate,
    pub(crate) license_path: PathBuf,
    pub(crate) issuer_key_path: Option<PathBuf>,
    pub(crate) self_hosted_appliance: bool,
    pub(crate) expected_tenant_id: Option<[u8; 16]>,
    pub(crate) pinned_roots: Vec<PublicKey>,
    last_seen_digest: Option<[u8; 48]>,
}

impl LicenseReloadConfig {
    pub(crate) fn new(
        shared_gate: SharedLicenseGate,
        license_path: PathBuf,
        issuer_key_path: Option<PathBuf>,
        self_hosted_appliance: bool,
        expected_tenant_id: Option<[u8; 16]>,
    ) -> Self {
        let initial_digest = fs::read(&license_path).ok().map(|bytes| sha384(&bytes));
        Self {
            shared_gate,
            license_path,
            issuer_key_path,
            self_hosted_appliance,
            expected_tenant_id,
            pinned_roots: pinned_vendor_issuer_keys(),
            last_seen_digest: initial_digest,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_pinned_roots(mut self, roots: Vec<PublicKey>) -> Self {
        self.pinned_roots = roots;
        self
    }

    pub(super) fn reload_if_changed(&mut self, force: bool) -> Result<bool, String> {
        let bytes = fs::read(&self.license_path).map_err(|err| {
            let lic_err = LicenseError::Io(format!(
                "cannot read license file {}: {err}",
                self.license_path.display()
            ));
            lic_err.to_string()
        })?;
        let digest = sha384(&bytes);
        if !force && self.last_seen_digest == Some(digest) {
            return Ok(false);
        }
        self.last_seen_digest = Some(digest);
        let result = if self.self_hosted_appliance {
            self.shared_gate.reload_from_files_with_roots(
                &self.license_path,
                self.issuer_key_path.as_deref(),
                &self.pinned_roots,
                self.expected_tenant_id,
            )
        } else if let Some(issuer_path) = &self.issuer_key_path {
            self.shared_gate.reload_from_files(
                &self.license_path,
                issuer_path,
                self.expected_tenant_id,
            )
        } else {
            Err(LicenseError::Missing)
        };
        result.map(|_| true).map_err(|err| err.to_string())
    }
}

/// Handle to the background config-watcher thread. Cancels and joins on drop.
pub(crate) struct ConfigWatcherHandle {
    cancel: CancellationToken,
    join: Option<thread::JoinHandle<()>>,
}

impl ConfigWatcherHandle {
    pub(super) fn new(cancel: CancellationToken, join: thread::JoinHandle<()>) -> Self {
        Self {
            cancel,
            join: Some(join),
        }
    }
}

impl Drop for ConfigWatcherHandle {
    fn drop(&mut self) {
        self.cancel.cancel();
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

#[cfg(test)]
#[path = "license_reload_tests.rs"]
mod tests;
