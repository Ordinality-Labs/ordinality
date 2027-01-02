//! Per-directory metadata-validated caches for appliance IAM state,
//! `service-config.json`, `ApplianceCa`, and in-process certificate serial
//! reservation.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime};

use serde_json::Value;

use super::iam_types::{ApplianceIamState, IAM_STATE_FILE};
use super::{random_bytes, write_file, write_file_atomic, ApplianceCa, AwsLcKey};

const RACY_MTIME_WINDOW: Duration = Duration::from_millis(50);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileMetadataKey {
    len: u64,
    modified: Option<SystemTime>,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(unix)]
    ctime: i64,
    #[cfg(unix)]
    ctime_nsec: i64,
}

impl FileMetadataKey {
    fn from_path(path: &Path) -> Option<Self> {
        let meta = fs::metadata(path).ok()?;
        if !meta.is_file() {
            return None;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            Some(Self {
                len: meta.len(),
                modified: meta.modified().ok(),
                dev: meta.dev(),
                ino: meta.ino(),
                ctime: meta.ctime(),
                ctime_nsec: meta.ctime_nsec(),
            })
        }
        #[cfg(not(unix))]
        {
            Some(Self {
                len: meta.len(),
                modified: meta.modified().ok(),
            })
        }
    }
}

fn canonical_appliance_dir(appliance_dir: &Path) -> PathBuf {
    fs::canonicalize(appliance_dir).unwrap_or_else(|_| appliance_dir.to_path_buf())
}

fn is_racy_mtime(modified: Option<SystemTime>, now: SystemTime) -> bool {
    match modified {
        None => true,
        Some(m) => match now.duration_since(m) {
            Ok(age) => age < RACY_MTIME_WINDOW,
            Err(_) => true,
        },
    }
}

#[derive(Clone)]
struct CachedJsonFile<T> {
    meta: FileMetadataKey,
    raw_bytes: Arc<[u8]>,
    parsed: T,
}

fn iam_state_cache() -> &'static Mutex<BTreeMap<PathBuf, CachedJsonFile<ApplianceIamState>>> {
    static CACHE: OnceLock<Mutex<BTreeMap<PathBuf, CachedJsonFile<ApplianceIamState>>>> =
        OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn service_config_cache() -> &'static Mutex<BTreeMap<PathBuf, CachedJsonFile<Value>>> {
    static CACHE: OnceLock<Mutex<BTreeMap<PathBuf, CachedJsonFile<Value>>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(BTreeMap::new()))
}

struct CachedApplianceCa {
    ca_der_meta: FileMetadataKey,
    ca_key_meta: FileMetadataKey,
    ca_der_bytes: Arc<[u8]>,
    ca_key_bytes: Arc<[u8]>,
    ca: Arc<ApplianceCa>,
}

fn ca_cache() -> &'static Mutex<BTreeMap<PathBuf, CachedApplianceCa>> {
    static CACHE: OnceLock<Mutex<BTreeMap<PathBuf, CachedApplianceCa>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(BTreeMap::new()))
}

#[cfg(test)]
fn iam_state_parse_counts() -> &'static Mutex<BTreeMap<PathBuf, usize>> {
    static COUNTS: OnceLock<Mutex<BTreeMap<PathBuf, usize>>> = OnceLock::new();
    COUNTS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

#[cfg(test)]
fn service_config_parse_counts() -> &'static Mutex<BTreeMap<PathBuf, usize>> {
    static COUNTS: OnceLock<Mutex<BTreeMap<PathBuf, usize>>> = OnceLock::new();
    COUNTS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

#[cfg(test)]
fn ca_load_counts() -> &'static Mutex<BTreeMap<PathBuf, usize>> {
    static COUNTS: OnceLock<Mutex<BTreeMap<PathBuf, usize>>> = OnceLock::new();
    COUNTS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

#[cfg(test)]
fn lock_hold_stats() -> &'static Mutex<BTreeMap<PathBuf, (u64, u128)>> {
    static STATS: OnceLock<Mutex<BTreeMap<PathBuf, (u64, u128)>>> = OnceLock::new();
    STATS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

#[cfg(test)]
pub(super) fn record_lock_hold_ns(appliance_dir: &Path, elapsed_ns: u128) {
    let key = canonical_appliance_dir(appliance_dir);
    let mut guard = lock_hold_stats()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let entry = guard.entry(key).or_insert((0, 0));
    entry.0 = entry.0.saturating_add(1);
    entry.1 = entry.1.saturating_add(elapsed_ns);
}

#[cfg(test)]
pub(super) fn reset_lock_hold_stats(appliance_dir: &Path) {
    let key = canonical_appliance_dir(appliance_dir);
    let mut guard = lock_hold_stats()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard.remove(&key);
}

#[cfg(test)]
pub(super) fn read_lock_hold_stats(appliance_dir: &Path) -> (u64, u128) {
    let key = canonical_appliance_dir(appliance_dir);
    lock_hold_stats()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&key)
        .copied()
        .unwrap_or((0, 0))
}

#[cfg(test)]
pub(super) fn iam_state_parse_count_for(appliance_dir: &Path) -> usize {
    let key = canonical_appliance_dir(appliance_dir);
    iam_state_parse_counts()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&key)
        .copied()
        .unwrap_or(0)
}

#[cfg(test)]
pub(super) fn service_config_parse_count_for(appliance_dir: &Path) -> usize {
    let key = canonical_appliance_dir(appliance_dir);
    service_config_parse_counts()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&key)
        .copied()
        .unwrap_or(0)
}

#[cfg(test)]
pub(super) fn ca_load_count_for(appliance_dir: &Path) -> usize {
    let key = canonical_appliance_dir(appliance_dir);
    ca_load_counts()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&key)
        .copied()
        .unwrap_or(0)
}

pub(super) fn load_iam_state_cached(appliance_dir: &Path) -> Result<ApplianceIamState, String> {
    let path = appliance_dir.join(IAM_STATE_FILE);
    let cache_key = canonical_appliance_dir(appliance_dir);
    let now = SystemTime::now();
    let current_meta = FileMetadataKey::from_path(&path);

    let cached = {
        let guard = iam_state_cache()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.get(&cache_key).cloned()
    };

    let mut pre_read_bytes: Option<Vec<u8>> = None;
    if let (Some(meta), Some(entry)) = (current_meta, cached)
        && entry.meta == meta
    {
        if !is_racy_mtime(meta.modified, now) {
            return Ok(entry.parsed);
        }
        let bytes = fs::read(&path).map_err(|err| format!("read {}: {err}", path.display()))?;
        if bytes.as_slice() == entry.raw_bytes.as_ref() {
            return Ok(entry.parsed);
        }
        pre_read_bytes = Some(bytes);
    }

    let bytes = match pre_read_bytes {
        Some(b) => b,
        None => fs::read(&path).map_err(|err| format!("read {}: {err}", path.display()))?,
    };
    let after_meta = FileMetadataKey::from_path(&path);
    let val: Value =
        serde_json::from_slice(&bytes).map_err(|err| format!("parse {}: {err}", path.display()))?;
    let parsed = ApplianceIamState::from_json(&val)?;

    #[cfg(test)]
    {
        let mut counts = iam_state_parse_counts()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *counts.entry(cache_key.clone()).or_insert(0) += 1;
    }

    if let Some(meta) = after_meta {
        let mut guard = iam_state_cache()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.insert(
            cache_key,
            CachedJsonFile {
                meta,
                raw_bytes: Arc::from(bytes.into_boxed_slice()),
                parsed: parsed.clone(),
            },
        );
    }
    Ok(parsed)
}

pub(super) fn save_iam_state_cached(
    appliance_dir: &Path,
    state: &ApplianceIamState,
) -> Result<(), String> {
    let path = appliance_dir.join(IAM_STATE_FILE);
    let bytes = serde_json::to_vec(&state.to_json())
        .map_err(|err| format!("serialize iam-state.json: {err}"))?;
    write_file_atomic(&path, &bytes, false)?;
    let cache_key = canonical_appliance_dir(appliance_dir);
    let mut guard = iam_state_cache()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(meta) = FileMetadataKey::from_path(&path) {
        guard.insert(
            cache_key,
            CachedJsonFile {
                meta,
                raw_bytes: Arc::from(bytes.into_boxed_slice()),
                parsed: state.clone(),
            },
        );
    } else {
        guard.remove(&cache_key);
    }
    Ok(())
}

pub(super) fn load_service_config_json_cached(appliance_dir: &Path) -> Result<Value, String> {
    let path = appliance_dir.join("service-config.json");
    let cache_key = canonical_appliance_dir(appliance_dir);
    let now = SystemTime::now();
    let current_meta = FileMetadataKey::from_path(&path);

    let cached = {
        let guard = service_config_cache()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.get(&cache_key).cloned()
    };

    let mut pre_read_bytes: Option<Vec<u8>> = None;
    if let (Some(meta), Some(entry)) = (current_meta, cached)
        && entry.meta == meta
    {
        if !is_racy_mtime(meta.modified, now) {
            return Ok(entry.parsed);
        }
        let bytes = fs::read(&path).map_err(|err| format!("read {}: {err}", path.display()))?;
        if bytes.as_slice() == entry.raw_bytes.as_ref() {
            return Ok(entry.parsed);
        }
        pre_read_bytes = Some(bytes);
    }

    let bytes = match pre_read_bytes {
        Some(b) => b,
        None => fs::read(&path).map_err(|err| format!("read {}: {err}", path.display()))?,
    };
    let after_meta = FileMetadataKey::from_path(&path);
    let parsed: Value =
        serde_json::from_slice(&bytes).map_err(|err| format!("parse {}: {err}", path.display()))?;

    #[cfg(test)]
    {
        let mut counts = service_config_parse_counts()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *counts.entry(cache_key.clone()).or_insert(0) += 1;
    }

    if let Some(meta) = after_meta {
        let mut guard = service_config_cache()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.insert(
            cache_key,
            CachedJsonFile {
                meta,
                raw_bytes: Arc::from(bytes.into_boxed_slice()),
                parsed: parsed.clone(),
            },
        );
    }
    Ok(parsed)
}

pub(super) fn save_service_config_json_cached(
    appliance_dir: &Path,
    val: &Value,
) -> Result<(), String> {
    let path = appliance_dir.join("service-config.json");
    let bytes =
        serde_json::to_vec(val).map_err(|err| format!("serialize service-config.json: {err}"))?;
    write_file_atomic(&path, &bytes, false)?;
    let cache_key = canonical_appliance_dir(appliance_dir);
    let mut guard = service_config_cache()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(meta) = FileMetadataKey::from_path(&path) {
        guard.insert(
            cache_key,
            CachedJsonFile {
                meta,
                raw_bytes: Arc::from(bytes.into_boxed_slice()),
                parsed: val.clone(),
            },
        );
    } else {
        guard.remove(&cache_key);
    }
    Ok(())
}

pub(super) fn load_appliance_ca_cached(appliance_dir: &Path) -> Result<Arc<ApplianceCa>, String> {
    let ca_der_path = appliance_dir.join("tls").join("ca.der");
    let ca_key_path = appliance_dir.join("tls").join("ca.key.der");
    let cache_key = canonical_appliance_dir(appliance_dir);
    let now = SystemTime::now();
    let ca_der_meta = FileMetadataKey::from_path(&ca_der_path);
    let ca_key_meta = FileMetadataKey::from_path(&ca_key_path);

    let mut pre_read: Option<(Vec<u8>, Vec<u8>)> = None;
    if let (Some(der_meta), Some(key_meta)) = (ca_der_meta, ca_key_meta) {
        let cached_opt = {
            let guard = ca_cache()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.get(&cache_key).map(|entry| {
                (
                    entry.ca_der_meta,
                    entry.ca_key_meta,
                    Arc::clone(&entry.ca_der_bytes),
                    Arc::clone(&entry.ca_key_bytes),
                    Arc::clone(&entry.ca),
                )
            })
        };
        if let Some((c_der_meta, c_key_meta, c_der_bytes, c_key_bytes, ca)) = cached_opt
            && c_der_meta == der_meta
            && c_key_meta == key_meta
        {
            if !is_racy_mtime(der_meta.modified, now) && !is_racy_mtime(key_meta.modified, now) {
                return Ok(ca);
            }
            let der_bytes =
                fs::read(&ca_der_path).map_err(|err| format!("read tls/ca.der: {err}"))?;
            let key_bytes =
                fs::read(&ca_key_path).map_err(|err| format!("read tls/ca.key.der: {err}"))?;
            if der_bytes.as_slice() == c_der_bytes.as_ref()
                && key_bytes.as_slice() == c_key_bytes.as_ref()
            {
                return Ok(ca);
            }
            pre_read = Some((der_bytes, key_bytes));
        }
    }

    let (ca_der, ca_key_der) = match pre_read {
        Some(pair) => pair,
        None => {
            let der = fs::read(&ca_der_path).map_err(|err| format!("read tls/ca.der: {err}"))?;
            let key =
                fs::read(&ca_key_path).map_err(|err| format!("read tls/ca.key.der: {err}"))?;
            (der, key)
        }
    };
    let after_der_meta = FileMetadataKey::from_path(&ca_der_path);
    let after_key_meta = FileMetadataKey::from_path(&ca_key_path);
    let ca = Arc::new(ApplianceCa::from_pkcs8_and_der(
        "ordinality-appliance-ca",
        ca_der.clone(),
        &ca_key_der,
    )?);

    #[cfg(test)]
    {
        let mut counts = ca_load_counts()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *counts.entry(cache_key.clone()).or_insert(0) += 1;
    }

    if let (Some(der_meta), Some(key_meta)) = (after_der_meta, after_key_meta) {
        let mut guard = ca_cache()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.insert(
            cache_key,
            CachedApplianceCa {
                ca_der_meta: der_meta,
                ca_key_meta: key_meta,
                ca_der_bytes: Arc::from(ca_der.into_boxed_slice()),
                ca_key_bytes: Arc::from(ca_key_der.into_boxed_slice()),
                ca: Arc::clone(&ca),
            },
        );
    }
    Ok(ca)
}

#[derive(Default)]
struct SerialCommitState {
    in_flight: BTreeSet<u64>,
    committed_floor: u64,
    highest_own_committed_next: u64,
}

struct SerialTracker {
    next_candidate: AtomicU64,
    commit_state: Mutex<SerialCommitState>,
}

fn serial_tracker(appliance_dir: &Path) -> Arc<SerialTracker> {
    static TRACKERS: OnceLock<Mutex<BTreeMap<PathBuf, Arc<SerialTracker>>>> = OnceLock::new();
    let key = canonical_appliance_dir(appliance_dir);
    let table = TRACKERS.get_or_init(|| Mutex::new(BTreeMap::new()));
    let mut guard = table
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    Arc::clone(guard.entry(key).or_insert_with(|| {
        Arc::new(SerialTracker {
            next_candidate: AtomicU64::new(0),
            commit_state: Mutex::new(SerialCommitState::default()),
        })
    }))
}

pub(super) struct SerialReservation {
    tracker: Arc<SerialTracker>,
    serial: u64,
    committed: bool,
}

impl SerialReservation {
    pub(super) fn serial(&self) -> u64 {
        self.serial
    }

    pub(super) fn mark_committed(&mut self) {
        self.committed = true;
    }
}

impl Drop for SerialReservation {
    fn drop(&mut self) {
        {
            let mut guard = self
                .tracker
                .commit_state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.in_flight.remove(&self.serial);
        }
        if !self.committed {
            let expected = self.serial.saturating_add(1);
            let _ = self.tracker.next_candidate.compare_exchange(
                expected,
                self.serial,
                Ordering::AcqRel,
                Ordering::Acquire,
            );
        }
    }
}

/// Reserves a candidate certificate serial outside `with_iam_state_lock` using
/// a per-directory atomic counter seeded from `seed_next_serial`.
pub(super) fn reserve_candidate_serial(
    appliance_dir: &Path,
    seed_next_serial: u64,
) -> SerialReservation {
    let tracker = serial_tracker(appliance_dir);
    let candidate = loop {
        let current = tracker.next_candidate.load(Ordering::Acquire);
        let candidate = current.max(seed_next_serial);
        let next = candidate.saturating_add(1);
        if tracker
            .next_candidate
            .compare_exchange_weak(current, next, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            break candidate;
        }
    };
    {
        let mut guard = tracker
            .commit_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.in_flight.insert(candidate);
    }
    SerialReservation {
        tracker,
        serial: candidate,
        committed: false,
    }
}

/// Checks inside `with_iam_state_lock` whether `candidate_serial` can be
/// committed directly or must be re-signed with `state_next_serial` due to an
/// external writer advancing `next_cert_serial` or a seat-quota boundary race.
pub(super) fn needs_serial_resign(
    appliance_dir: &Path,
    candidate_serial: u64,
    state_next_serial: u64,
    already_counted: bool,
    active_seats: u64,
    max_seats: u64,
) -> bool {
    let tracker = serial_tracker(appliance_dir);
    let mut guard = tracker
        .commit_state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if state_next_serial < guard.highest_own_committed_next {
        guard.committed_floor = state_next_serial;
        guard.highest_own_committed_next = 0;
    } else if state_next_serial != guard.highest_own_committed_next {
        guard.committed_floor = guard.committed_floor.max(state_next_serial);
    }
    let external_collision = candidate_serial < guard.committed_floor;
    let seat_quota_gap_risk = !already_counted
        && active_seats.saturating_add(guard.in_flight.len() as u64) > max_seats
        && candidate_serial != state_next_serial;
    external_collision || seat_quota_gap_risk
}

/// Updates the per-directory serial tracker after `save_iam_state` succeeds
/// inside `with_iam_state_lock`.
pub(super) fn record_serial_commit(appliance_dir: &Path, new_next_serial: u64, resigned: bool) {
    let tracker = serial_tracker(appliance_dir);
    tracker
        .next_candidate
        .fetch_max(new_next_serial, Ordering::AcqRel);
    let mut guard = tracker
        .commit_state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if resigned {
        guard.committed_floor = guard.committed_floor.max(new_next_serial);
    }
    guard.highest_own_committed_next = new_next_serial;
}

pub(super) struct PreMintedCredential {
    pub(super) ca: Arc<ApplianceCa>,
    pub(super) peer_secret: [u8; 32],
    pub(super) serial_reservation: SerialReservation,
    pub(super) not_before_secs: u64,
    pub(super) not_after_secs: u64,
    pub(super) expires_at_ms: u64,
    pub(super) peer_identity: String,
    pub(super) leaf_digest_hex: String,
    pub(super) secret_rel: String,
    pub(super) cert_der: Vec<u8>,
    pub(super) key_pkcs8: Vec<u8>,
}

/// Loads the cached CA, reserves a candidate serial, signs the short-lived
/// client certificate, and writes the content-addressed per-user secret file
/// outside `with_iam_state_lock`.
pub(super) fn pre_mint_client_credential(
    appliance_dir: &Path,
    seed_next_serial: u64,
    identity_prefix: &str,
    sanitized_sub: &str,
    service_identity: &str,
    now_ms: u64,
    cert_ttl_secs: u64,
) -> Result<PreMintedCredential, String> {
    let ca = load_appliance_ca_cached(appliance_dir)?;
    let peer_secret = random_bytes::<32>()?;
    let client_key = AwsLcKey::generate()?;
    let serial_reservation = reserve_candidate_serial(appliance_dir, seed_next_serial);
    let candidate_serial = serial_reservation.serial();
    let not_before_secs = (now_ms / 1000).saturating_sub(60);
    let not_after_secs = (now_ms / 1000).saturating_add(cert_ttl_secs);
    let expires_at_ms = not_after_secs.saturating_mul(1000);
    let peer_identity =
        format!("{identity_prefix}-{sanitized_sub}-{candidate_serial}.{service_identity}");
    let (cert_der, key_pkcs8, leaf_digest) = ca.mint_short_lived_client_leaf_with_key(
        &peer_identity,
        candidate_serial,
        not_before_secs,
        not_after_secs,
        client_key,
    )?;
    let leaf_digest_hex = hex::encode(leaf_digest);
    let secret_rel = format!("secrets/users/{}.secret", &leaf_digest_hex[..16]);
    write_file(&appliance_dir.join(&secret_rel), &peer_secret, true)?;
    Ok(PreMintedCredential {
        ca,
        peer_secret,
        serial_reservation,
        not_before_secs,
        not_after_secs,
        expires_at_ms,
        peer_identity,
        leaf_digest_hex,
        secret_rel,
        cert_der,
        key_pkcs8,
    })
}

pub(super) struct ReconciledCredential {
    pub(super) peer_identity: String,
    pub(super) leaf_digest_hex: String,
    pub(super) secret_rel: String,
    pub(super) cert_der: Vec<u8>,
    pub(super) key_pkcs8: Vec<u8>,
    pub(super) unused_secret_file: Option<String>,
    pub(super) resigned: bool,
}

/// Reconciles a pre-minted credential against the authoritative locked state.
/// On cross-process serial collision, service-identity drift, or seat-quota
/// boundary contention, re-signs using `state.next_cert_serial` and writes the
/// replacement secret file; otherwise reuses the pre-minted certificate and
/// secret file directly.
#[allow(clippy::too_many_arguments)]
pub(super) fn reconcile_or_resign_credential(
    appliance_dir: &Path,
    state: &mut ApplianceIamState,
    snapshot_service_identity: &str,
    identity_prefix: &str,
    sanitized_sub: &str,
    already_counted: bool,
    active_seats: u64,
    max_seats: u64,
    pre: PreMintedCredential,
) -> Result<(ReconciledCredential, SerialReservation), String> {
    let candidate_serial = pre.serial_reservation.serial();
    let resign = state.service_identity != snapshot_service_identity
        || needs_serial_resign(
            appliance_dir,
            candidate_serial,
            state.next_cert_serial,
            already_counted,
            active_seats,
            max_seats,
        );
    if resign {
        let serial = state.next_cert_serial;
        state.next_cert_serial = state.next_cert_serial.saturating_add(1);
        let peer_identity = format!(
            "{identity_prefix}-{sanitized_sub}-{serial}.{}",
            state.service_identity
        );
        let key = AwsLcKey::from_pkcs8(&pre.key_pkcs8)?;
        let (cert_der, key_pkcs8, leaf_digest) = pre.ca.mint_short_lived_client_leaf_with_key(
            &peer_identity,
            serial,
            pre.not_before_secs,
            pre.not_after_secs,
            key,
        )?;
        let leaf_digest_hex = hex::encode(leaf_digest);
        let secret_rel = format!("secrets/users/{}.secret", &leaf_digest_hex[..16]);
        write_file(&appliance_dir.join(&secret_rel), &pre.peer_secret, true)?;
        let unused_secret_file = (secret_rel != pre.secret_rel).then_some(pre.secret_rel);
        Ok((
            ReconciledCredential {
                peer_identity,
                leaf_digest_hex,
                secret_rel,
                cert_der,
                key_pkcs8,
                unused_secret_file,
                resigned: true,
            },
            pre.serial_reservation,
        ))
    } else {
        state.next_cert_serial = state
            .next_cert_serial
            .max(candidate_serial.saturating_add(1));
        Ok((
            ReconciledCredential {
                peer_identity: pre.peer_identity,
                leaf_digest_hex: pre.leaf_digest_hex,
                secret_rel: pre.secret_rel,
                cert_der: pre.cert_der,
                key_pkcs8: pre.key_pkcs8,
                unused_secret_file: None,
                resigned: false,
            },
            pre.serial_reservation,
        ))
    }
}
