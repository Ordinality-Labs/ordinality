//! Zero-downtime configuration hot reload and `SIGHUP` support for
//! `pqvcs-m8-production-service`.
//!
//! Validates every candidate `service-config.json` completely before swapping
//! in-memory TLS peers, revocations, and configured scopes. On any validation
//! or I/O error the last valid snapshot remains active and existing listeners
//! are never dropped.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::Duration;

use pqvcs_hosted_net::tls::{cert_digest, PeerPin, TlsPeerReloadHandle};
use pqvcs_hosted_net::{
    CancellationToken, HostedScope as WireScope, PeerCredential, PeerRole, TransportError,
};
use pqvcs_hosted_service::license::{pinned_vendor_issuer_keys, LicenseError, SharedLicenseGate};
use pqvcs_hosted_service::{hosted_scope_digest, ControlPlaneService};
use pqvcs_hosted_store::HostedStateStore;
use pqvcs_kernel::crypto::PublicKey;
use pqvcs_server_proofs::change_proof::sha384;
use pqvcs_wire::hosted_enrollment::{EnrollmentPreview, HostedScope as CoreScope};
use serde_json::Value;

use crate::{
    array, fail, fixed_hex_array, hex_bytes, parse_scope_pair, parse_tls_scope, read_file, string,
    CONFIG_SCHEMA,
};

/// Default polling interval for `service-config.json` change detection.
pub(crate) const DEFAULT_POLL_INTERVAL: Duration = Duration::from_millis(200);

/// Thread-safe, atomically swappable map of configured wire scopes to core scopes.
#[derive(Clone)]
pub(crate) struct SharedConfiguredScopes {
    inner: Arc<RwLock<Arc<BTreeMap<WireScope, CoreScope>>>>,
}

impl SharedConfiguredScopes {
    pub(crate) fn new(scopes: BTreeMap<WireScope, CoreScope>) -> Self {
        Self {
            inner: Arc::new(RwLock::new(Arc::new(scopes))),
        }
    }

    pub(crate) fn snapshot(&self) -> Arc<BTreeMap<WireScope, CoreScope>> {
        self.inner
            .read()
            .map(|guard| Arc::clone(&guard))
            .unwrap_or_else(|poisoned| Arc::clone(&poisoned.into_inner()))
    }

    pub(crate) fn replace(&self, scopes: BTreeMap<WireScope, CoreScope>) {
        let next = Arc::new(scopes);
        match self.inner.write() {
            Ok(mut guard) => *guard = next,
            Err(poisoned) => *poisoned.into_inner() = next,
        }
    }
}

type ScopeDigestMap = BTreeMap<WireScope, [u8; 48]>;
type ParsedTlsPeers = (
    BTreeMap<String, PeerPin>,
    BTreeSet<[u8; 48]>,
    Vec<PeerCredential>,
);

/// Thread-safe, atomically swappable map of wire scopes to hosted scope digests.
#[derive(Clone)]
pub(crate) struct SharedScopeDigests {
    inner: Arc<RwLock<Arc<ScopeDigestMap>>>,
}

impl SharedScopeDigests {
    pub(crate) fn from_configured_scopes(
        configured_scopes: &BTreeMap<WireScope, CoreScope>,
    ) -> Result<Self, TransportError> {
        let map = compute_scope_digests(configured_scopes)?;
        Ok(Self {
            inner: Arc::new(RwLock::new(Arc::new(map))),
        })
    }

    pub(crate) fn snapshot(&self) -> Arc<BTreeMap<WireScope, [u8; 48]>> {
        self.inner
            .read()
            .map(|guard| Arc::clone(&guard))
            .unwrap_or_else(|poisoned| Arc::clone(&poisoned.into_inner()))
    }

    pub(crate) fn replace(&self, digests: BTreeMap<WireScope, [u8; 48]>) {
        let next = Arc::new(digests);
        match self.inner.write() {
            Ok(mut guard) => *guard = next,
            Err(poisoned) => *poisoned.into_inner() = next,
        }
    }
}

pub(crate) fn compute_scope_digests(
    configured_scopes: &BTreeMap<WireScope, CoreScope>,
) -> Result<BTreeMap<WireScope, [u8; 48]>, TransportError> {
    let mut map = BTreeMap::new();
    for (wire, core) in configured_scopes {
        map.insert(wire.clone(), hosted_scope_digest(core)?);
    }
    Ok(map)
}

#[cfg(unix)]
#[allow(unsafe_code)]
mod sighup {
    use std::sync::atomic::{AtomicBool, Ordering};

    static SIGHUP_PENDING: AtomicBool = AtomicBool::new(false);

    extern "C" fn handle_sighup(_sig: libc::c_int) {
        SIGHUP_PENDING.store(true, Ordering::SeqCst);
    }

    pub(super) struct SighupGuard {
        prev: libc::sigaction,
    }

    impl SighupGuard {
        pub(super) fn install() -> Result<Self, String> {
            // SAFETY: Zero-initializing `libc::sigaction` and installing an
            // async-signal-safe handler that only sets an `AtomicBool`.
            unsafe {
                let mut prev: libc::sigaction = std::mem::zeroed();
                let mut action: libc::sigaction = std::mem::zeroed();
                action.sa_sigaction = handle_sighup as *const () as usize;
                action.sa_flags = libc::SA_RESTART;
                libc::sigemptyset(&mut action.sa_mask);
                if libc::sigaction(libc::SIGHUP, &action, &mut prev) != 0 {
                    return Err("ERR_M8_SERVICE_RUNTIME: failed to register SIGHUP handler".into());
                }
                Ok(Self { prev })
            }
        }
    }

    impl Drop for SighupGuard {
        fn drop(&mut self) {
            // SAFETY: Restores the previous `SIGHUP` disposition captured by `install()`.
            unsafe {
                let _ = libc::sigaction(libc::SIGHUP, &self.prev, std::ptr::null_mut());
            }
        }
    }

    pub(super) fn take_pending() -> bool {
        SIGHUP_PENDING.swap(false, Ordering::SeqCst)
    }
}

#[cfg(not(unix))]
mod sighup {
    pub(super) struct SighupGuard;

    impl SighupGuard {
        pub(super) fn install() -> Result<Self, String> {
            Ok(Self)
        }
    }

    pub(super) fn take_pending() -> bool {
        false
    }
}

pub(crate) struct BootstrapEnrollmentSpec {
    pub(crate) wire_scope: WireScope,
    pub(crate) actor: String,
    pub(crate) request_id: Vec<u8>,
    pub(crate) preview: Vec<u8>,
    pub(crate) identities: Vec<String>,
}

pub(crate) struct ReloadCandidate {
    pub(crate) configured_scopes: BTreeMap<WireScope, CoreScope>,
    pub(crate) scope_digests: BTreeMap<WireScope, [u8; 48]>,
    pub(crate) pins: BTreeMap<String, PeerPin>,
    pub(crate) revoked_leaf_digests: BTreeSet<[u8; 48]>,
    pub(crate) framed_peers: Vec<PeerCredential>,
    pub(crate) bootstrap_enrollments: Vec<BootstrapEnrollmentSpec>,
}

/// Parses and validates `tls.peers` and `tls.revokedLeafDigestsHex` from a `tls` JSON object.
pub(crate) fn parse_tls_peers_and_revocations(
    tls: &Value,
    base: &Path,
) -> Result<ParsedTlsPeers, String> {
    let mut pins = BTreeMap::new();
    let mut framed_peers = Vec::new();
    for peer in array(tls, "peers")? {
        let identity = string(peer, "identity")?;
        let role = match string(peer, "role")?.as_str() {
            "client" => PeerRole::Client,
            "operator" => PeerRole::Operator,
            _ => return fail("ERR_M8_SERVICE_CONFIG", "peer role"),
        };
        let secret = read_file(base, &string(peer, "secretFile")?, "tls peer secretFile")?;
        if secret.len() < 32 {
            return fail(
                "ERR_M8_SERVICE_CONFIG",
                "peer secret must be at least 32 bytes",
            );
        }
        let mut credential = if role == PeerRole::Client {
            PeerCredential::client(identity.clone(), secret)
        } else {
            PeerCredential::operator(identity.clone(), secret)
        };
        if let Some(scopes) = peer.get("scopes").and_then(Value::as_array) {
            for scope_value in scopes {
                credential = credential.allow_scope(parse_tls_scope(scope_value)?);
            }
        }
        framed_peers.push(credential);
        let leaf_digests =
            fixed_hex_array::<48>(array(peer, "leafDigestsHex")?, "leafDigestsHex[]")?;
        if leaf_digests.is_empty() {
            return fail(
                "ERR_M8_SERVICE_CONFIG",
                "peer must pin at least one leaf digest",
            );
        }
        if pins
            .insert(identity, PeerPin { role, leaf_digests })
            .is_some()
        {
            return fail("ERR_M8_SERVICE_CONFIG", "duplicate TLS peer identity");
        }
    }
    let revoked_leaf_digests = fixed_hex_array::<48>(
        array(tls, "revokedLeafDigestsHex")?,
        "revokedLeafDigestsHex[]",
    )?;
    Ok((pins, revoked_leaf_digests, framed_peers))
}

/// Parses and validates optional `bootstrapEnrollment` entries against `configured_scopes`.
pub(crate) fn parse_bootstrap_enrollments(
    config: &Value,
    base: &Path,
    configured_scopes: &BTreeMap<WireScope, CoreScope>,
) -> Result<Vec<BootstrapEnrollmentSpec>, String> {
    let entries: Vec<&Value> = match config.get("bootstrapEnrollment") {
        None => Vec::new(),
        Some(value) if value.is_object() => vec![value],
        Some(value) if value.is_array() => {
            let items = value.as_array().expect("checked array");
            if items.iter().any(|item| !item.is_object()) {
                return fail(
                    "ERR_M8_SERVICE_CONFIG",
                    "bootstrapEnrollment entries must be objects",
                );
            }
            items.iter().collect()
        }
        Some(_) => {
            return fail(
                "ERR_M8_SERVICE_CONFIG",
                "bootstrapEnrollment must be an object or array of objects",
            );
        }
    };
    let mut specs = Vec::with_capacity(entries.len());
    for bootstrap in entries {
        let preview_file = string(bootstrap, "previewFile")?;
        let preview = read_file(base, &preview_file, "bootstrapEnrollment.previewFile")?;
        let actor = string(bootstrap, "actor")?;
        let request_id = hex_bytes(bootstrap, "requestIdHex")?;
        let identities = array(bootstrap, "identities")?
            .iter()
            .map(|value| {
                value.as_str().map(str::to_owned).ok_or_else(|| {
                    "ERR_M8_SERVICE_CONFIG: bootstrap identity must be a string".to_owned()
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let enrollment_preview = EnrollmentPreview::decode(&preview)
            .map_err(|_| "ERR_M8_SERVICE_CONFIG: bootstrap enrollment preview".to_owned())?;
        let wire_scope = WireScope::new(
            enrollment_preview.scope.team_id,
            enrollment_preview.scope.repository.repository_id,
            enrollment_preview.scope.authority_journal_id,
            enrollment_preview.scope.target_log_id,
            String::from_utf8(enrollment_preview.scope.target.clone())
                .map_err(|_| "ERR_M8_SERVICE_CONFIG: bootstrap target is not UTF-8".to_owned())?,
        )
        .map_err(|_| "ERR_M8_SERVICE_CONFIG: bootstrap scope".to_owned())?;
        if configured_scopes.get(&wire_scope) != Some(&enrollment_preview.scope) {
            return fail(
                "ERR_M8_SERVICE_CONFIG",
                "bootstrap enrollment scope is not an exact configured scope",
            );
        }
        specs.push(BootstrapEnrollmentSpec {
            wire_scope,
            actor,
            request_id,
            preview,
            identities,
        });
    }
    Ok(specs)
}

/// Validates a candidate `service-config.json` payload completely before any
/// in-memory state is swapped.
pub(crate) fn validate_reload_candidate(
    bytes: &[u8],
    base: &Path,
    required_service_leaf_digest: [u8; 48],
    required_root_certs_der: &BTreeSet<Vec<u8>>,
) -> Result<ReloadCandidate, String> {
    if bytes.len() > 1024 * 1024 {
        return fail("ERR_M8_SERVICE_CONFIG", "config exceeds 1 MiB");
    }
    let config: Value = serde_json::from_slice(bytes)
        .map_err(|_| "ERR_M8_SERVICE_CONFIG: malformed JSON".to_owned())?;
    if string(&config, "schema")? != CONFIG_SCHEMA {
        return fail("ERR_M8_SERVICE_CONFIG", "schema");
    }

    let scope_values = array(&config, "scopes")?;
    if scope_values.is_empty() {
        return fail("ERR_M8_SERVICE_CONFIG", "at least one scope is required");
    }
    let mut configured_scopes = BTreeMap::new();
    for value in scope_values {
        let (wire, core) = parse_scope_pair(value)?;
        if configured_scopes.insert(wire, core).is_some() {
            return fail("ERR_M8_SERVICE_CONFIG", "duplicate scope");
        }
    }
    let scope_digests = compute_scope_digests(&configured_scopes)
        .map_err(|_| "ERR_M8_SERVICE_CONFIG: invalid scope digest".to_owned())?;

    let tls = crate::object(&config, "tls")?;
    let service_leaf_digests = fixed_hex_array::<48>(
        array(tls, "serviceLeafDigestsHex")?,
        "serviceLeafDigestsHex[]",
    )?;
    if service_leaf_digests.is_empty()
        || !service_leaf_digests.contains(&required_service_leaf_digest)
    {
        return fail(
            "ERR_M8_SERVICE_CONFIG",
            "serviceLeafDigestsHex no longer pins the active service leaf certificate",
        );
    }

    let candidate_roots: BTreeSet<Vec<u8>> = array(tls, "rootCertificatesDer")?
        .iter()
        .map(|value| {
            value
                .as_str()
                .ok_or_else(|| {
                    "ERR_M8_SERVICE_CONFIG: root certificate entries must be paths".to_owned()
                })
                .and_then(|path| read_file(base, path, "tls.rootCertificatesDer"))
        })
        .collect::<Result<BTreeSet<_>, _>>()?;
    if candidate_roots.is_empty()
        || !required_root_certs_der
            .iter()
            .all(|root| candidate_roots.contains(root))
    {
        return fail(
            "ERR_M8_SERVICE_CONFIG",
            "candidate reload removes a required trust root certificate",
        );
    }

    let (pins, revoked_leaf_digests, framed_peers) = parse_tls_peers_and_revocations(tls, base)?;
    let bootstrap_enrollments = parse_bootstrap_enrollments(&config, base, &configured_scopes)?;

    Ok(ReloadCandidate {
        configured_scopes,
        scope_digests,
        pins,
        revoked_leaf_digests,
        framed_peers,
        bootstrap_enrollments,
    })
}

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

    fn reload_if_changed(&mut self, force: bool) -> Result<bool, String> {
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

/// Coordinates atomic hot reloads of TLS peers, revocations, configured scopes,
/// and offline `license.txt` files.
pub(crate) struct ConfigReloader<S> {
    config_path: PathBuf,
    required_service_leaf_digest: [u8; 48],
    required_root_certs_der: BTreeSet<Vec<u8>>,
    tls_reload: TlsPeerReloadHandle,
    shared_scopes: SharedConfiguredScopes,
    shared_scope_digests: SharedScopeDigests,
    control_plane: Arc<ControlPlaneService<S>>,
    enrolled_scopes: BTreeSet<WireScope>,
    last_loaded_digest: Option<[u8; 48]>,
    license_reload: Option<LicenseReloadConfig>,
}

impl<S: HostedStateStore + Send + 'static> ConfigReloader<S> {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        config_path: PathBuf,
        service_leaf_cert_der: &[u8],
        root_certs_der: &[Vec<u8>],
        tls_reload: TlsPeerReloadHandle,
        shared_scopes: SharedConfiguredScopes,
        shared_scope_digests: SharedScopeDigests,
        control_plane: Arc<ControlPlaneService<S>>,
        initial_enrolled_scopes: BTreeSet<WireScope>,
    ) -> Self {
        let initial_digest = fs::read(&config_path).ok().map(|bytes| sha384(&bytes));
        Self {
            config_path,
            required_service_leaf_digest: cert_digest(service_leaf_cert_der),
            required_root_certs_der: root_certs_der.iter().cloned().collect(),
            tls_reload,
            shared_scopes,
            shared_scope_digests,
            control_plane,
            enrolled_scopes: initial_enrolled_scopes,
            last_loaded_digest: initial_digest,
            license_reload: None,
        }
    }

    /// Attaches zero-downtime `license.txt` hot-reload configuration.
    pub(crate) fn with_license_reload(
        mut self,
        license_reload: Option<LicenseReloadConfig>,
    ) -> Self {
        self.license_reload = license_reload;
        self
    }

    /// Validates and atomically applies a candidate `license.txt` without
    /// replacing an active valid license on failure.
    #[cfg(test)]
    pub(crate) fn reload_license_now(&mut self) -> Result<bool, String> {
        match &mut self.license_reload {
            Some(lic) => lic.reload_if_changed(true),
            None => Ok(false),
        }
    }

    /// Reads, validates, and atomically applies `service-config.json`.
    /// On any error, all in-memory snapshots remain at the last valid state.
    pub(crate) fn reload_now(&mut self) -> Result<bool, String> {
        let bytes = fs::read(&self.config_path)
            .map_err(|_| "ERR_M8_SERVICE_CONFIG: cannot read config file".to_owned())?;
        let digest = sha384(&bytes);
        let base = self
            .config_path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        let candidate = validate_reload_candidate(
            &bytes,
            &base,
            self.required_service_leaf_digest,
            &self.required_root_certs_der,
        )?;

        // Enroll any newly added bootstrap scopes before exposing them.
        let mut newly_enrolled = Vec::new();
        for spec in &candidate.bootstrap_enrollments {
            if self.enrolled_scopes.contains(&spec.wire_scope) {
                continue;
            }
            let identity_refs: Vec<&str> = spec.identities.iter().map(String::as_str).collect();
            let response = self
                .control_plane
                .enroll_bootstrap(
                    &spec.actor,
                    spec.request_id.clone(),
                    &spec.preview,
                    &identity_refs,
                )
                .map_err(|_| "ERR_M8_SERVICE_RELOAD: bootstrap enrollment failed".to_owned())?;
            if !matches!(
                response.outcome.as_str(),
                "host-accepted" | "host-inert-retry"
            ) {
                return fail(
                    "ERR_M8_SERVICE_RELOAD",
                    format!("bootstrap enrollment outcome {}", response.outcome),
                );
            }
            newly_enrolled.push(spec.wire_scope.clone());
        }

        // Swap TLS snapshot first (performs final peer-pin consistency validation).
        self.tls_reload
            .reload(
                &candidate.pins,
                &candidate.revoked_leaf_digests,
                candidate.framed_peers,
            )
            .map_err(|err| format!("ERR_M8_SERVICE_RELOAD: invalid TLS peer snapshot: {err}"))?;

        self.shared_scopes.replace(candidate.configured_scopes);
        self.shared_scope_digests.replace(candidate.scope_digests);
        for scope in newly_enrolled {
            self.enrolled_scopes.insert(scope);
        }
        self.last_loaded_digest = Some(digest);
        Ok(true)
    }

    /// Checks whether `service-config.json` or `license.txt` has changed (or
    /// `force` is true) and applies validated reloads.
    pub(crate) fn poll_once(&mut self, force: bool) -> Result<bool, String> {
        let mut reloaded = false;
        let config_changed = if force {
            true
        } else {
            let bytes = fs::read(&self.config_path)
                .map_err(|_| "ERR_M8_SERVICE_CONFIG: cannot read config file".to_owned())?;
            let digest = sha384(&bytes);
            self.last_loaded_digest != Some(digest)
        };
        if config_changed {
            reloaded |= self.reload_now()?;
        }
        if let Some(lic) = &mut self.license_reload {
            reloaded |= lic.reload_if_changed(force)?;
        }
        Ok(reloaded)
    }
}

/// Handle to the background config-watcher thread. Cancels and joins on drop.
pub(crate) struct ConfigWatcherHandle {
    cancel: CancellationToken,
    join: Option<thread::JoinHandle<()>>,
}

impl Drop for ConfigWatcherHandle {
    fn drop(&mut self) {
        self.cancel.cancel();
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

/// Spawns a background watcher thread that reloads `service-config.json` on
/// file change or `SIGHUP` (when `install_sighup` is true).
pub(crate) fn spawn_config_watcher<S: HostedStateStore + Send + 'static>(
    mut reloader: ConfigReloader<S>,
    poll_interval: Duration,
    install_sighup: bool,
) -> Result<ConfigWatcherHandle, String> {
    let sighup_guard = if install_sighup {
        Some(sighup::SighupGuard::install()?)
    } else {
        None
    };
    let cancel = CancellationToken::new();
    let cancel_thread = cancel.clone();
    let join = thread::Builder::new()
        .name("m8-config-watcher".to_owned())
        .spawn(move || {
            let _guard = sighup_guard;
            while !cancel_thread.is_cancelled() {
                let forced = install_sighup && sighup::take_pending();
                if let Err(err) = reloader.poll_once(forced) {
                    eprintln!("WARN_M8_CONFIG_RELOAD: keeping last valid config: {err}");
                }
                thread::sleep(poll_interval);
            }
        })
        .map_err(|_| "ERR_M8_SERVICE_RUNTIME: failed to spawn config watcher".to_owned())?;
    Ok(ConfigWatcherHandle {
        cancel,
        join: Some(join),
    })
}
