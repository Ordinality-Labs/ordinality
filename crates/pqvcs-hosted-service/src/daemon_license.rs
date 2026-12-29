//! Runtime offline license hot reload and enforcement for enterprise appliance
//! daemons (`witness-operator`, `backup-custody`, and `telemetry`).
//!
//! Periodically watches `license.txt` on disk and atomically swaps the active
//! [`VerifiedApplianceLicense`] when a valid renewal or quota upgrade is
//! installed, without restarting the daemon process. On any malformed,
//! tampered, wrong-issuer, wrong-tenant, missing-entitlement, or expired
//! candidate, the last valid license remains active in memory and the exact
//! `ERR_LICENSE_*` error is surfaced.

use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::Duration;

use pqvcs_hosted_net::{
    CancellationToken, HostedRequest, HostedResponse, PeerRole, ServiceHandler, TransportError,
};
use pqvcs_kernel::crypto::PublicKey;
use pqvcs_wire::sha384;

use crate::license::{
    current_time_ms, daemon_required_entitlement, load_and_verify_license,
    load_and_verify_pinned_license, pinned_vendor_issuer_keys, DeploymentMode, LicenseError,
    LicenseStatus, VerifiedApplianceLicense,
};

/// Loads, verifies, and checks daemon entitlement for a configured offline
/// license, returning both the verified license and its hot-reload spec.
pub(crate) fn load_and_verify_daemon_license(
    license_path: PathBuf,
    issuer_key_path: Option<PathBuf>,
    daemon: &str,
    check_time_ms: Option<u64>,
    deployment_mode: DeploymentMode,
) -> Result<(VerifiedApplianceLicense, DaemonLicenseSpec), LicenseError> {
    let verified = if deployment_mode.requires_pinned_vendor_root() {
        load_and_verify_pinned_license(
            &license_path,
            issuer_key_path.as_deref(),
            &pinned_vendor_issuer_keys(),
        )?
    } else {
        let Some(issuer_path) = issuer_key_path.as_deref() else {
            return Err(LicenseError::Missing);
        };
        load_and_verify_license(&license_path, issuer_path)?
    };
    let expected_tenant_id = Some(verified.payload().tenant_id);
    let now_ms = check_time_ms.unwrap_or_else(current_time_ms);
    if let Some(entitlement) = daemon_required_entitlement(daemon) {
        verified.authorize_entitlement_at(None, entitlement, now_ms)?;
    }
    let spec = DaemonLicenseSpec {
        daemon: daemon.to_owned(),
        license_path,
        issuer_key_path,
        check_time_ms,
        deployment_mode,
        pinned_roots: None,
        expected_tenant_id,
    };
    Ok((verified, spec))
}

/// Default polling interval for daemon `license.txt` hot-reload detection.
pub const DEFAULT_DAEMON_LICENSE_POLL_INTERVAL: Duration = Duration::from_secs(1);

/// Configuration describing how a running daemon reloads its offline license.
#[derive(Debug, Clone)]
pub struct DaemonLicenseSpec {
    /// Daemon discriminator (`witness-operator`, `backup-custody`, or `telemetry`).
    pub daemon: String,
    /// Resolved path to the mounted `license.txt` file.
    pub license_path: PathBuf,
    /// Resolved path to the configured issuer public key file, if any. Modes
    /// that pin the compiled-in vendor roots allow it to be absent.
    pub issuer_key_path: Option<PathBuf>,
    /// Optional fixed check timestamp override (used by deterministic tests).
    pub check_time_ms: Option<u64>,
    /// Deployment mode the daemon was configured with; decides whether the
    /// compiled-in vendor roots or the configured issuer key verifies.
    pub deployment_mode: DeploymentMode,
    /// Optional explicit pinned root keys override (defaults to compiled-in
    /// vendor roots when `deployment_mode` pins them and this is `None`).
    pub pinned_roots: Option<Vec<PublicKey>>,
    /// Optional expected tenant ID that reloaded licenses must match.
    pub expected_tenant_id: Option<[u8; 16]>,
}

/// Thread-safe, atomically swappable verified license handle for enterprise daemons.
#[derive(Debug, Clone)]
pub struct SharedDaemonLicense {
    inner: Arc<RwLock<Arc<VerifiedApplianceLicense>>>,
    daemon: String,
    check_time_ms: Option<u64>,
}

impl SharedDaemonLicense {
    /// Wraps an initial verified license for `daemon`.
    pub fn new(
        daemon: String,
        initial: VerifiedApplianceLicense,
        check_time_ms: Option<u64>,
    ) -> Self {
        Self {
            inner: Arc::new(RwLock::new(Arc::new(initial))),
            daemon,
            check_time_ms,
        }
    }

    /// Returns a lock-free snapshot of the currently active verified license.
    pub fn snapshot(&self) -> Arc<VerifiedApplianceLicense> {
        self.inner
            .read()
            .map(|guard| Arc::clone(&guard))
            .unwrap_or_else(|poisoned| Arc::clone(&poisoned.into_inner()))
    }

    /// Atomically replaces the active verified license.
    pub fn replace(&self, next: VerifiedApplianceLicense) {
        let wrapped = Arc::new(next);
        match self.inner.write() {
            Ok(mut guard) => *guard = wrapped,
            Err(poisoned) => *poisoned.into_inner() = wrapped,
        }
    }

    /// Authorizes the daemon's required entitlement against the currently
    /// active license at `now_ms`.
    pub fn authorize_at(&self, now_ms: u64) -> Result<LicenseStatus, LicenseError> {
        let active = self.snapshot();
        let Some(entitlement) = daemon_required_entitlement(&self.daemon) else {
            return Ok(active.status_at(now_ms));
        };
        active.authorize_entitlement_at(None, entitlement, now_ms)
    }

    /// Authorizes the daemon's required entitlement at the configured test
    /// timestamp or current UTC wall clock.
    pub fn authorize_now(&self) -> Result<LicenseStatus, LicenseError> {
        let now_ms = self.check_time_ms.unwrap_or_else(current_time_ms);
        self.authorize_at(now_ms)
    }

    /// Reads, cryptographically verifies, and validates a candidate `license.txt`
    /// file, atomically swapping it into memory on success.
    ///
    /// If the candidate is missing, malformed, tampered, signed by an untrusted
    /// issuer, bound to a different tenant, missing the daemon's required
    /// entitlement, or expired past its grace window, the previously active
    /// valid license remains untouched and the exact [`LicenseError`] is returned.
    pub fn reload_from_spec(
        &self,
        spec: &DaemonLicenseSpec,
    ) -> Result<VerifiedApplianceLicense, LicenseError> {
        let verified =
            if spec.pinned_roots.is_some() || spec.deployment_mode.requires_pinned_vendor_root() {
                let roots = spec
                    .pinned_roots
                    .clone()
                    .unwrap_or_else(pinned_vendor_issuer_keys);
                load_and_verify_pinned_license(
                    &spec.license_path,
                    spec.issuer_key_path.as_deref(),
                    &roots,
                )?
            } else {
                let Some(issuer_key_path) = spec.issuer_key_path.as_deref() else {
                    return Err(LicenseError::Missing);
                };
                load_and_verify_license(&spec.license_path, issuer_key_path)?
            };

        let expected_tenant = spec
            .expected_tenant_id
            .or_else(|| Some(self.snapshot().payload().tenant_id));
        let now_ms = spec.check_time_ms.unwrap_or_else(current_time_ms);
        if let Some(entitlement) = daemon_required_entitlement(&spec.daemon) {
            verified.authorize_entitlement_at(expected_tenant, entitlement, now_ms)?;
        } else if let Some(expected) = expected_tenant
            && verified.payload().tenant_id != expected
        {
            return Err(LicenseError::TenantMismatch);
        }

        self.replace(verified.clone());
        Ok(verified)
    }
}

/// Stateful poller that reloads a daemon's `license.txt` when its bytes change.
pub struct DaemonLicenseReloader {
    spec: DaemonLicenseSpec,
    shared: SharedDaemonLicense,
    last_seen_digest: Option<[u8; 48]>,
}

impl DaemonLicenseReloader {
    /// Creates a reloader seeded with the current on-disk digest of `license.txt`.
    pub fn new(spec: DaemonLicenseSpec, shared: SharedDaemonLicense) -> Self {
        let initial_digest = fs::read(&spec.license_path)
            .ok()
            .map(|bytes| sha384(&bytes));
        Self {
            spec,
            shared,
            last_seen_digest: initial_digest,
        }
    }

    /// Checks whether `license.txt` changed on disk (or `force` is true) and
    /// applies a validated reload if so.
    ///
    /// Returns `Ok(true)` when a new license was atomically swapped in,
    /// `Ok(false)` when unchanged, or `Err(LicenseError)` when the candidate
    /// was rejected (preserving the last valid license in memory).
    pub fn poll_once(&mut self, force: bool) -> Result<bool, LicenseError> {
        let bytes = fs::read(&self.spec.license_path).map_err(|err| {
            LicenseError::Io(format!(
                "cannot read license file {}: {err}",
                self.spec.license_path.display()
            ))
        })?;
        let digest = sha384(&bytes);
        if !force && self.last_seen_digest == Some(digest) {
            return Ok(false);
        }
        self.last_seen_digest = Some(digest);
        self.shared.reload_from_spec(&self.spec)?;
        Ok(true)
    }
}

/// Handle to a background daemon license watcher thread. Stops and joins on drop.
pub struct DaemonLicenseWatcherHandle {
    cancel: CancellationToken,
    join: Option<thread::JoinHandle<()>>,
}

impl Drop for DaemonLicenseWatcherHandle {
    fn drop(&mut self) {
        self.cancel.cancel();
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

/// Spawns a background thread that periodically polls `license.txt` for
/// zero-downtime daemon license renewals and quota updates.
pub fn spawn_daemon_license_watcher(
    spec: DaemonLicenseSpec,
    shared: SharedDaemonLicense,
    poll_interval: Duration,
) -> Result<DaemonLicenseWatcherHandle, std::io::Error> {
    let mut reloader = DaemonLicenseReloader::new(spec, shared);
    let cancel = CancellationToken::new();
    let cancel_thread = cancel.clone();
    let join = thread::Builder::new()
        .name("daemon-license-watcher".to_owned())
        .spawn(move || {
            while !cancel_thread.is_cancelled() {
                if let Err(err) = reloader.poll_once(false) {
                    eprintln!("WARN_DAEMON_LICENSE_RELOAD: keeping last valid license: {err}");
                }
                thread::sleep(poll_interval);
            }
        })?;
    Ok(DaemonLicenseWatcherHandle {
        cancel,
        join: Some(join),
    })
}

/// Returns `true` when `operation` is a read-only inspection or portable exit
/// operation that must remain permanently unlocked even if a license expires.
fn is_permanently_unlocked_daemon_op(daemon_kind: &str, operation: &str) -> bool {
    match daemon_kind {
        "witness-operator" => operation == "witness-status",
        "backup-custody" => matches!(operation, "restore" | "status"),
        "telemetry" => matches!(operation, "status" | "audit-read"),
        _ => false,
    }
}

/// Wraps an enterprise daemon [`ServiceHandler`] with live runtime license
/// authorization backed by [`SharedDaemonLicense`].
///
/// Enterprise write operations fail closed with the exact `ERR_LICENSE_*` code
/// if the active license expires past its grace window or lacks the daemon's
/// required entitlement, while read-only status/audit and backup restore
/// operations remain permanently unlocked.
pub struct LicensedDaemonService<H> {
    inner: H,
    daemon_kind: String,
    license: Option<SharedDaemonLicense>,
}

impl<H> LicensedDaemonService<H> {
    /// Wraps `inner` with optional live license enforcement.
    pub fn new(
        inner: H,
        daemon_kind: impl Into<String>,
        license: Option<SharedDaemonLicense>,
    ) -> Self {
        Self {
            inner,
            daemon_kind: daemon_kind.into(),
            license,
        }
    }

    /// Returns a reference to the underlying handler.
    pub const fn inner(&self) -> &H {
        &self.inner
    }
}

impl<H: ServiceHandler> ServiceHandler for LicensedDaemonService<H> {
    fn handle(
        &self,
        role: PeerRole,
        request: HostedRequest,
    ) -> Result<HostedResponse, TransportError> {
        self.handle_authenticated(role, "", request)
    }

    fn handle_authenticated(
        &self,
        role: PeerRole,
        identity: &str,
        request: HostedRequest,
    ) -> Result<HostedResponse, TransportError> {
        if let Some(shared) = &self.license
            && !is_permanently_unlocked_daemon_op(&self.daemon_kind, &request.operation)
        {
            shared
                .authorize_now()
                .map_err(|err| TransportError::Rejected(err.code().to_owned()))?;
        }
        self.inner.handle_authenticated(role, identity, request)
    }
}
