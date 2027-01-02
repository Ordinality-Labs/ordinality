//! Internal IAM helpers: shared SIEM audit exporter cache, expired credential
//! pruning, repository scope filtering, and formatting utilities.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use serde_json::Value;

use super::iam::{load_iam_state, save_iam_state, with_iam_state_lock};
use super::iam_license::resolve_appliance_deployment_mode;
use super::iam_types::{ApplianceIamState, RegisteredRepository, RevokeUserResult};
use super::write_file;
use crate::control_plane_audit::JsonlAuditExporter;

/// Returns a shared process-wide [`JsonlAuditExporter`] for `appliance_dir`
/// and `audit_jsonl_file` so its in-memory `tail_cache` stays warm across
/// logins and admin operations, tagged with the appliance's `DeploymentMode`.
pub(super) fn shared_audit_exporter(
    appliance_dir: &Path,
    audit_jsonl_file: &str,
) -> Result<JsonlAuditExporter, String> {
    static EXPORTERS: OnceLock<Mutex<BTreeMap<PathBuf, JsonlAuditExporter>>> = OnceLock::new();
    let base = fs::canonicalize(appliance_dir).unwrap_or_else(|_| appliance_dir.to_path_buf());
    let key = base.join(audit_jsonl_file);
    let table = EXPORTERS.get_or_init(|| Mutex::new(BTreeMap::new()));
    let exporter = {
        let mut guard = table
            .lock()
            .map_err(|_| "audit exporter cache poisoned".to_owned())?;
        guard
            .entry(key.clone())
            .or_insert_with(|| JsonlAuditExporter::new(key))
            .clone()
    };
    Ok(match resolve_appliance_deployment_mode(appliance_dir) {
        Ok(mode) => exporter.with_deployment_mode(mode),
        Err(_) => exporter,
    })
}

pub(super) fn append_login_audit_best_effort(
    appliance_dir: &Path,
    audit_jsonl_file: &str,
    now_ms: u64,
    principal: &str,
    scope_digest: &[u8; 48],
    action: &str,
    outcome: &str,
) {
    if let Ok(exporter) = shared_audit_exporter(appliance_dir, audit_jsonl_file) {
        let _ = exporter.append_governance_event(now_ms, principal, scope_digest, action, outcome);
    }
}

pub(super) fn append_appliance_governance_event(
    appliance_dir: &Path,
    now_ms: u64,
    principal_identity: &str,
    action: &str,
    outcome: &str,
) -> Result<(), String> {
    let state = load_iam_state(appliance_dir)?;
    append_appliance_governance_event_with_state(
        appliance_dir,
        &state,
        now_ms,
        principal_identity,
        action,
        outcome,
    )
}

pub(super) fn append_appliance_governance_event_with_state(
    appliance_dir: &Path,
    state: &ApplianceIamState,
    now_ms: u64,
    principal_identity: &str,
    action: &str,
    outcome: &str,
) -> Result<(), String> {
    let scope_digest = primary_scope_digest(state)?;
    let exporter = shared_audit_exporter(appliance_dir, &state.audit_jsonl_file)?;
    exporter.append_governance_event(now_ms, principal_identity, &scope_digest, action, outcome)?;
    Ok(())
}

pub(super) type RevokedCredentialsBatch = (Vec<String>, Vec<String>, Vec<String>);

/// Revokes all active credentials in `state` matching any identifier in `targets`,
/// updates `service-config.json` (`revokedLeafDigestsHex` and `tls.peers`), and
/// returns `(revoked_identities, revoked_leaf_digests_hex, expired_secret_files)`.
///
/// Matching by `subject`, `peer_identity`, or `leaf_digest_hex` takes precedence
/// over `email` matching. When falling back to `email`, if active credentials
/// belonging to multiple distinct subjects match, returns an error without
/// revoking any credentials to prevent cross-user revocation.
pub(super) fn revoke_matching_credentials_in_state(
    state: &mut ApplianceIamState,
    svc_cfg: &mut Value,
    targets: &[&str],
    now_ms: u64,
) -> Result<RevokedCredentialsBatch, String> {
    let direct_indices: Vec<usize> = state
        .issued_credentials
        .iter()
        .enumerate()
        .filter(|(_, cred)| {
            !cred.revoked
                && cred.expires_at_ms > now_ms
                && targets.iter().any(|target| {
                    !target.is_empty()
                        && (cred.subject == *target
                            || cred.peer_identity == *target
                            || cred.leaf_digest_hex.eq_ignore_ascii_case(target))
                })
        })
        .map(|(idx, _)| idx)
        .collect();

    let matched_indices = if !direct_indices.is_empty() {
        direct_indices
    } else {
        let email_indices: Vec<usize> = state
            .issued_credentials
            .iter()
            .enumerate()
            .filter(|(_, cred)| {
                !cred.revoked
                    && cred.expires_at_ms > now_ms
                    && targets.iter().any(|target| {
                        !target.is_empty()
                            && cred
                                .email
                                .as_deref()
                                .is_some_and(|e| e.eq_ignore_ascii_case(target))
                    })
            })
            .map(|(idx, _)| idx)
            .collect();
        let distinct_subjects: HashSet<&str> = email_indices
            .iter()
            .map(|&idx| state.issued_credentials[idx].subject.as_str())
            .collect();
        if distinct_subjects.len() > 1 {
            return Err(
                "ambiguous email matches multiple subjects; specify an exact subject, peer_identity, or leaf_digest_hex"
                    .to_owned(),
            );
        }
        email_indices
    };

    let mut revoked_identities = Vec::with_capacity(matched_indices.len());
    let mut revoked_leaf_digests_hex = Vec::with_capacity(matched_indices.len());
    for idx in matched_indices {
        let cred = &mut state.issued_credentials[idx];
        cred.revoked = true;
        cred.revoked_at_ms = Some(now_ms);
        revoked_identities.push(cred.peer_identity.clone());
        revoked_leaf_digests_hex.push(cred.leaf_digest_hex.clone());
    }

    if !revoked_identities.is_empty()
        && let Some(tls) = svc_cfg.get_mut("tls")
    {
        if let Some(revoked_arr) = tls
            .get_mut("revokedLeafDigestsHex")
            .and_then(Value::as_array_mut)
        {
            for digest in &revoked_leaf_digests_hex {
                if !revoked_arr
                    .iter()
                    .any(|v| v.as_str().is_some_and(|s| s.eq_ignore_ascii_case(digest)))
                {
                    revoked_arr.push(Value::String(digest.clone()));
                }
            }
        }
        if let Some(peers) = tls.get_mut("peers").and_then(Value::as_array_mut) {
            peers.retain(|peer| {
                let id = peer.get("identity").and_then(Value::as_str).unwrap_or("");
                !revoked_identities.iter().any(|rev| rev == id)
            });
        }
    }
    let expired_secret_files = prune_expired_credentials(state, svc_cfg, now_ms);
    Ok((
        revoked_identities,
        revoked_leaf_digests_hex,
        expired_secret_files,
    ))
}

pub(super) fn filter_authorized_repos(
    repositories: &[RegisteredRepository],
    requested_repo_id: Option<&str>,
    allowed_repo_filter: &[String],
) -> Vec<RegisteredRepository> {
    repositories
        .iter()
        .filter(|repo| {
            let matches_requested = requested_repo_id
                .is_none_or(|req| repo.repository_id_hex.eq_ignore_ascii_case(req));
            let matches_binding = allowed_repo_filter.is_empty()
                || allowed_repo_filter
                    .iter()
                    .any(|r| r.eq_ignore_ascii_case(&repo.repository_id_hex));
            matches_requested && matches_binding
        })
        .cloned()
        .collect()
}

pub(super) fn prune_expired_credentials(
    state: &mut ApplianceIamState,
    svc_cfg: &mut Value,
    now_ms: u64,
) -> Vec<String> {
    let mut active = Vec::with_capacity(state.issued_credentials.len());
    let mut expired = Vec::new();
    for cred in state.issued_credentials.drain(..) {
        if cred.expires_at_ms <= now_ms {
            expired.push(cred);
        } else {
            active.push(cred);
        }
    }
    state.issued_credentials = active;
    if expired.is_empty() {
        return Vec::new();
    }

    let active_identities: HashSet<&str> = state
        .issued_credentials
        .iter()
        .map(|cred| cred.peer_identity.as_str())
        .collect();
    let active_digests: HashSet<String> = state
        .issued_credentials
        .iter()
        .map(|cred| cred.leaf_digest_hex.to_ascii_lowercase())
        .collect();
    let active_secret_files: HashSet<&str> = state
        .issued_credentials
        .iter()
        .map(|cred| cred.secret_file.as_str())
        .collect();

    let mut expired_identities = HashSet::with_capacity(expired.len());
    let mut expired_digests = HashSet::with_capacity(expired.len());
    let mut expired_secret_files = Vec::with_capacity(expired.len());
    for cred in &expired {
        if !active_identities.contains(cred.peer_identity.as_str()) {
            expired_identities.insert(cred.peer_identity.as_str());
        }
        let digest_lower = cred.leaf_digest_hex.to_ascii_lowercase();
        if !active_digests.contains(&digest_lower) {
            expired_digests.insert(digest_lower);
        }
        if !active_secret_files.contains(cred.secret_file.as_str()) {
            expired_secret_files.push(cred.secret_file.clone());
        }
    }

    if let Some(tls) = svc_cfg.get_mut("tls") {
        if let Some(peers) = tls.get_mut("peers").and_then(Value::as_array_mut) {
            peers.retain(|peer| {
                peer.get("identity")
                    .and_then(Value::as_str)
                    .is_none_or(|id| !expired_identities.contains(id))
            });
        }
        if let Some(revoked_arr) = tls
            .get_mut("revokedLeafDigestsHex")
            .and_then(Value::as_array_mut)
        {
            revoked_arr.retain(|v| {
                v.as_str()
                    .is_none_or(|s| !expired_digests.contains(&s.to_ascii_lowercase()))
            });
        }
    }

    expired_secret_files
}

pub(super) fn delete_expired_secret_files(appliance_dir: &Path, secret_files: &[String]) {
    for secret_rel in secret_files {
        if is_user_secret_rel_path(secret_rel) {
            let _ = fs::remove_file(appliance_dir.join(secret_rel));
        }
    }
}

fn is_user_secret_rel_path(rel: &str) -> bool {
    let mut components = Path::new(rel).components();
    matches!(
        (
            components.next(),
            components.next(),
            components.next(),
            components.next(),
        ),
        (
            Some(std::path::Component::Normal(a)),
            Some(std::path::Component::Normal(b)),
            Some(std::path::Component::Normal(_)),
            None,
        ) if a == "secrets" && b == "users"
    )
}

pub(super) fn decode_fixed_hex<const N: usize>(raw: &str, field: &str) -> Result<[u8; N], String> {
    let bytes = hex::decode(raw).map_err(|_| format!("{field} must be valid hex"))?;
    let len = bytes.len();
    bytes
        .try_into()
        .map_err(|_| format!("{field} must be {N} bytes (got {len})"))
}

pub(super) fn sanitize_identity_label(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if !out.ends_with('-') && !out.is_empty() {
            out.push('-');
        }
        if out.len() >= 32 {
            break;
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        "user".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Revokes all active per-user mTLS credentials matching `subject_or_identity`
/// (matches OIDC `sub`, `peer_identity`, or `leaf_digest_hex`), appends the
/// revoked leaf certificate digests to `service-config.json`, removes them from
/// `tls.peers`, and records a SIEM JSONL audit event.
pub fn revoke_user_credential(
    appliance_dir: &Path,
    subject_or_identity: &str,
    now_ms: u64,
) -> Result<RevokeUserResult, String> {
    revoke_user_credential_with_actor(appliance_dir, subject_or_identity, now_ms, None)
}

pub(super) fn revoke_user_credential_with_actor(
    appliance_dir: &Path,
    subject_or_identity: &str,
    now_ms: u64,
    actor: Option<&str>,
) -> Result<RevokeUserResult, String> {
    let (result, expired_secret_files, audit_jsonl_file, scope_digest) =
        with_iam_state_lock(appliance_dir, || {
            revoke_user_credential_locked(appliance_dir, subject_or_identity, now_ms)
        })?;
    delete_expired_secret_files(appliance_dir, &expired_secret_files);

    let principal = match actor {
        Some(a) => format!("{a}:{subject_or_identity}"),
        None => subject_or_identity.to_owned(),
    };
    let exporter = shared_audit_exporter(appliance_dir, &audit_jsonl_file)?;
    exporter.append_governance_event(
        now_ms,
        &principal,
        &scope_digest,
        "grant-revoke",
        "host-accepted",
    )?;
    Ok(result)
}

fn revoke_user_credential_locked(
    appliance_dir: &Path,
    subject_or_identity: &str,
    now_ms: u64,
) -> Result<(RevokeUserResult, Vec<String>, String, [u8; 48]), String> {
    let mut state = load_iam_state(appliance_dir)?;
    let mut svc_cfg = load_service_config_json(appliance_dir)?;
    let (revoked_identities, revoked_leaf_digests_hex, expired_secret_files) =
        revoke_matching_credentials_in_state(
            &mut state,
            &mut svc_cfg,
            &[subject_or_identity],
            now_ms,
        )?;
    if revoked_identities.is_empty() {
        return Err(format!(
            "no active credential found matching `{subject_or_identity}`"
        ));
    }
    save_service_config_json(appliance_dir, &svc_cfg)?;
    save_iam_state(appliance_dir, &state)?;

    let scope_digest = primary_scope_digest(&state)?;
    Ok((
        RevokeUserResult {
            target: subject_or_identity.to_owned(),
            revoked_identities,
            revoked_leaf_digests_hex,
        },
        expired_secret_files,
        state.audit_jsonl_file,
        scope_digest,
    ))
}

/// Resolves the path to the appliance SIEM JSONL audit log from `iam-state.json`.
pub(super) fn resolve_audit_log_path(appliance_dir: &Path) -> Result<PathBuf, String> {
    let state = load_iam_state(appliance_dir)?;
    Ok(appliance_dir.join(&state.audit_jsonl_file))
}

/// Reads and exports the appliance SIEM JSONL audit log, optionally writing a
/// copy to `output_path`.
pub fn export_audit_jsonl(
    appliance_dir: &Path,
    output_path: Option<&Path>,
) -> Result<String, String> {
    let state = load_iam_state(appliance_dir)?;
    let audit_path: PathBuf = appliance_dir.join(&state.audit_jsonl_file);
    let content = if audit_path.exists() {
        fs::read_to_string(&audit_path)
            .map_err(|err| format!("read audit log {}: {err}", audit_path.display()))?
    } else {
        String::new()
    };
    if let Some(out) = output_path {
        write_file(out, content.as_bytes(), false)?;
    }
    Ok(content)
}

pub(super) fn primary_scope_digest(state: &ApplianceIamState) -> Result<[u8; 48], String> {
    let first = state
        .repositories
        .first()
        .ok_or_else(|| "iam-state.json contains no registered repositories".to_owned())?;
    decode_fixed_hex::<48>(&first.scope_digest_hex, "scope_digest_hex")
}

pub(super) fn merge_idp_and_scim_groups(
    state: &ApplianceIamState,
    subject: &str,
    email: Option<&str>,
    idp_groups: &[String],
) -> Vec<String> {
    let mut merged = idp_groups.to_vec();
    for g in state.scim_groups_for_user(subject, email) {
        if !merged.iter().any(|existing| existing == &g) {
            merged.push(g);
        }
    }
    merged
}

pub(super) fn load_service_config_json(appliance_dir: &Path) -> Result<Value, String> {
    super::iam_cache::load_service_config_json_cached(appliance_dir)
}

pub(super) fn save_service_config_json(appliance_dir: &Path, val: &Value) -> Result<(), String> {
    super::iam_cache::save_service_config_json_cached(appliance_dir, val)
}
