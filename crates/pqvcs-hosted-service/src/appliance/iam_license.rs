//! Offline license authorization and active seat counting helpers for appliance IAM.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, SystemTime};

use aws_lc_rs::digest::{Context, SHA384};
use serde_json::Value;

use super::iam::load_service_config_json;
use super::iam_types::{ApplianceIamState, ScimUserIdentityIndex};
use crate::license::{
    load_and_verify_license, load_and_verify_pinned_license, pinned_vendor_issuer_keys,
    DeploymentMode, LicenseError, LicenseStatus, VerifiedApplianceLicense,
};

/// Window within which file mtime may not yet have ticked on coarse-timestamp
/// filesystems (e.g. Linux `CLOCK_REALTIME_COARSE`), requiring a fast content
/// digest check before accepting a metadata match.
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

#[derive(Debug, Clone)]
struct CachedVerifiedLicense {
    deployment_mode: DeploymentMode,
    license_meta: FileMetadataKey,
    issuer_meta: Option<FileMetadataKey>,
    content_digest: [u8; 48],
    license: VerifiedApplianceLicense,
}

#[derive(Debug, Clone)]
struct CachedApplianceLicense {
    service_config_meta: Option<FileMetadataKey>,
    deployment_mode: DeploymentMode,
    license_path: PathBuf,
    issuer_path: PathBuf,
    verified: Option<CachedVerifiedLicense>,
}

fn license_cache() -> &'static Mutex<BTreeMap<PathBuf, CachedApplianceLicense>> {
    static CACHE: OnceLock<Mutex<BTreeMap<PathBuf, CachedApplianceLicense>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(BTreeMap::new()))
}

#[cfg(test)]
fn verify_counts() -> &'static Mutex<BTreeMap<PathBuf, usize>> {
    static COUNTS: OnceLock<Mutex<BTreeMap<PathBuf, usize>>> = OnceLock::new();
    COUNTS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

#[cfg(test)]
pub(super) fn license_verify_count_for(appliance_dir: &Path) -> usize {
    let key = canonical_appliance_dir(appliance_dir);
    verify_counts()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&key)
        .copied()
        .unwrap_or(0)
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

fn compute_license_pair_digest(
    license_path: &Path,
    issuer_path: Option<&Path>,
) -> Option<[u8; 48]> {
    let license_bytes = fs::read(license_path).ok()?;
    let mut ctx = Context::new(&SHA384);
    ctx.update(&(license_bytes.len() as u64).to_be_bytes());
    ctx.update(&license_bytes);
    match issuer_path {
        Some(path) => {
            let issuer_bytes = fs::read(path).ok()?;
            ctx.update(&[1u8]);
            ctx.update(&(issuer_bytes.len() as u64).to_be_bytes());
            ctx.update(&issuer_bytes);
        }
        None => {
            ctx.update(&[0u8]);
        }
    }
    let digest = ctx.finish();
    <[u8; 48]>::try_from(digest.as_ref()).ok()
}

fn evict_verified_license(cache_key: &Path) {
    let mut guard = license_cache()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(entry) = guard.get_mut(cache_key) {
        entry.verified = None;
    }
}

pub(super) fn evict_verified_license_for(appliance_dir: &Path) {
    let key = canonical_appliance_dir(appliance_dir);
    evict_verified_license(&key);
}

/// Counts distinct active seats across active provisioned SCIM users and active
/// (non-revoked and non-expired) issued credentials at `now_ms`.
pub(crate) fn count_active_oidc_seats(state: &ApplianceIamState, now_ms: u64) -> u64 {
    active_oidc_subjects(state, now_ms).len() as u64
}

pub(super) fn active_oidc_subjects(state: &ApplianceIamState, now_ms: u64) -> BTreeSet<&str> {
    let mut subjects: BTreeSet<&str> = state
        .scim_users
        .iter()
        .filter(|user| user.active)
        .map(|user| user.id.as_str())
        .collect();
    let active_scim_index =
        ScimUserIdentityIndex::from_users(state.scim_users.iter().filter(|user| user.active));
    for cred in &state.issued_credentials {
        if cred.revoked || cred.expires_at_ms <= now_ms {
            continue;
        }
        if !active_scim_index.matches_identity(&cred.subject, cred.email.as_deref()) {
            subjects.insert(cred.subject.as_str());
        }
    }
    subjects
}

pub(super) fn resolve_appliance_deployment_mode(
    appliance_dir: &Path,
) -> Result<DeploymentMode, LicenseError> {
    let Ok(svc_cfg) = load_service_config_json(appliance_dir) else {
        return Ok(DeploymentMode::SelfHostedSingleTenant);
    };
    match svc_cfg.get("deploymentMode") {
        None => Ok(DeploymentMode::SelfHostedSingleTenant),
        Some(value) => value
            .as_str()
            .and_then(DeploymentMode::parse)
            .ok_or(LicenseError::Malformed("deploymentMode")),
    }
}

pub(super) fn load_and_authorize_appliance_license(
    appliance_dir: &Path,
    expected_tenant: [u8; 16],
    now_ms: u64,
) -> Result<VerifiedApplianceLicense, LicenseError> {
    let cache_key = canonical_appliance_dir(appliance_dir);
    let now = SystemTime::now();
    let svc_cfg_meta = FileMetadataKey::from_path(&appliance_dir.join("service-config.json"));

    let cached = {
        let guard = license_cache()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.get(&cache_key).cloned()
    };

    let (deployment_mode, license_path, issuer_path) = match &cached {
        Some(entry)
            if entry.service_config_meta == svc_cfg_meta
                && svc_cfg_meta.is_none_or(|m| !is_racy_mtime(m.modified, now)) =>
        {
            (
                entry.deployment_mode,
                entry.license_path.clone(),
                entry.issuer_path.clone(),
            )
        }
        _ => match resolve_appliance_license_config(appliance_dir) {
            Ok(resolved) => resolved,
            Err(err) => {
                evict_verified_license(&cache_key);
                return Err(err);
            }
        },
    };

    let Some(license_meta) = FileMetadataKey::from_path(&license_path) else {
        evict_verified_license(&cache_key);
        return Err(LicenseError::Missing);
    };
    let issuer_meta = FileMetadataKey::from_path(&issuer_path);
    if deployment_mode.is_local_evaluation() && issuer_meta.is_none() {
        evict_verified_license(&cache_key);
        return Err(LicenseError::Missing);
    }
    let issuer_opt = issuer_meta.map(|_| issuer_path.as_path());

    let verified = if let Some(entry) = &cached
        && entry.license_path == license_path
        && entry.issuer_path == issuer_path
        && let Some(cached_verified) = &entry.verified
        && cached_verified.deployment_mode == deployment_mode
        && cached_verified.license_meta == license_meta
        && cached_verified.issuer_meta == issuer_meta
        && ((!is_racy_mtime(license_meta.modified, now)
            && issuer_meta.is_none_or(|m| !is_racy_mtime(m.modified, now)))
            || compute_license_pair_digest(&license_path, issuer_opt)
                == Some(cached_verified.content_digest))
    {
        if entry.service_config_meta != svc_cfg_meta || entry.deployment_mode != deployment_mode {
            let mut guard = license_cache()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(current) = guard.get_mut(&cache_key)
                && current.license_path == license_path
                && current.issuer_path == issuer_path
            {
                current.service_config_meta = svc_cfg_meta;
                current.deployment_mode = deployment_mode;
            }
        }
        cached_verified.license.clone()
    } else {
        let verify_result = if deployment_mode.requires_pinned_vendor_root() {
            load_and_verify_pinned_license(&license_path, issuer_opt, &pinned_vendor_issuer_keys())
        } else if deployment_mode.is_local_evaluation() {
            load_and_verify_license(&license_path, &issuer_path)
        } else {
            load_and_verify_pinned_license(&license_path, issuer_opt, &pinned_vendor_issuer_keys())
        };
        let verified = match verify_result {
            Ok(v) => v,
            Err(err) => {
                evict_verified_license(&cache_key);
                return Err(err);
            }
        };
        #[cfg(test)]
        {
            let mut counts = verify_counts()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *counts.entry(cache_key.clone()).or_insert(0) += 1;
        }
        if let Some(content_digest) = compute_license_pair_digest(&license_path, issuer_opt) {
            let mut guard = license_cache()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.insert(
                cache_key,
                CachedApplianceLicense {
                    service_config_meta: svc_cfg_meta,
                    deployment_mode,
                    license_path,
                    issuer_path,
                    verified: Some(CachedVerifiedLicense {
                        deployment_mode,
                        license_meta,
                        issuer_meta,
                        content_digest,
                        license: verified.clone(),
                    }),
                },
            );
        }
        verified
    };
    let payload = verified.payload();
    if payload.tenant_id != expected_tenant {
        return Err(LicenseError::TenantMismatch);
    }
    if !payload.tier.is_commercial_enterprise() {
        return Err(LicenseError::InsufficientTier(payload.tier));
    }
    match verified.status_at(now_ms) {
        LicenseStatus::Active | LicenseStatus::InGracePeriod { .. } => Ok(verified),
        LicenseStatus::NotYetValid => Err(LicenseError::NotYetValid {
            issued_at_ms: payload.issued_at_ms,
        }),
        LicenseStatus::Expired { grace_ends_at_ms } => Err(LicenseError::Expired {
            expires_at_ms: payload.expires_at_ms,
            grace_ends_at_ms,
        }),
    }
}

pub(super) fn resolve_appliance_license_config(
    appliance_dir: &Path,
) -> Result<(DeploymentMode, PathBuf, PathBuf), LicenseError> {
    let default_license = appliance_dir.join("license.txt");
    let default_issuer = appliance_dir.join("keys").join("license-issuer.pub");
    let Ok(svc_cfg) = load_service_config_json(appliance_dir) else {
        return Ok((
            DeploymentMode::SelfHostedSingleTenant,
            default_license,
            default_issuer,
        ));
    };
    let deployment_mode = match svc_cfg.get("deploymentMode") {
        None => DeploymentMode::SelfHostedSingleTenant,
        Some(value) => value
            .as_str()
            .and_then(DeploymentMode::parse)
            .ok_or(LicenseError::Malformed("deploymentMode"))?,
    };
    let (license_path, issuer_path) = match svc_cfg.get("license").and_then(Value::as_object) {
        Some(lic_obj) => {
            let license_path = lic_obj
                .get("file")
                .and_then(Value::as_str)
                .map(|rel| appliance_dir.join(rel))
                .unwrap_or(default_license);
            let issuer_path = lic_obj
                .get("issuerPublicKeyFile")
                .and_then(Value::as_str)
                .map(|rel| appliance_dir.join(rel))
                .unwrap_or(default_issuer);
            (license_path, issuer_path)
        }
        None => (default_license, default_issuer),
    };
    Ok((deployment_mode, license_path, issuer_path))
}
