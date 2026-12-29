//! Internal IAM helpers: shared SIEM audit exporter cache, expired credential
//! pruning, repository scope filtering, and formatting utilities.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use serde_json::Value;

use super::iam_license::resolve_appliance_deployment_mode;
use super::iam_types::{ApplianceIamState, RegisteredRepository};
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

pub(super) fn append_oidc_audit_best_effort(
    appliance_dir: &Path,
    audit_jsonl_file: &str,
    now_ms: u64,
    principal: &str,
    scope_digest: &[u8; 48],
    outcome: &str,
) {
    if let Ok(exporter) = shared_audit_exporter(appliance_dir, audit_jsonl_file) {
        let _ = exporter.append_governance_event(
            now_ms,
            principal,
            scope_digest,
            "oidc-login",
            outcome,
        );
    }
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
