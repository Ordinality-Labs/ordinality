//! Appliance IAM state: multi-repository registration, OIDC configuration,
//! per-user short-lived mTLS credential issuance, per-user revocation, and
//! tamper-evident SIEM JSONL audit export.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use pqvcs_hosted_net::tls::cert_digest;
use pqvcs_kernel::crypto::SecretKey;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::record::PublicKeyFile;
use pqvcs_wire::hosted_bundle::{EnrollmentBundlePayload, SignedEnrollmentBundle};
use pqvcs_wire::hosted_enrollment::{
    EvidenceClass, HostedGrant, HostedRepositoryIdentity, HostedScope as CoreScope, RetentionTerms,
    TransferChoices,
};
use serde_json::{json, Value};

use super::iam_license::{
    active_oidc_subjects, load_and_authorize_appliance_license, resolve_appliance_deployment_mode,
};
pub use super::iam_types::{
    ApplianceIamState, IssuedUserCredential, OidcExchangeResult, RegisterRepoOptions,
    RegisteredRepository, RevokeUserResult, DEFAULT_AUDIT_JSONL_REL, IAM_STATE_FILE,
    IAM_STATE_SCHEMA,
};
use super::oidc::{hosted_grant_name, resolve_grants_for_groups, verify_oidc_jwt, OidcConfig};
use super::{
    random_bytes, write_file, write_file_atomic, ApplianceCa, DEFAULT_CANCEL_EXPORT_MS,
    DEFAULT_RETENTION_MS,
};
use crate::control_plane_audit::JsonlAuditExporter;
use crate::license::LicenseError;

const IAM_STATE_LOCK_FILE: &str = ".iam-state.lock";

fn iam_dir_mutex(appliance_dir: &Path) -> Result<Arc<Mutex<()>>, String> {
    static LOCKS: OnceLock<Mutex<BTreeMap<PathBuf, Arc<Mutex<()>>>>> = OnceLock::new();
    let key = fs::canonicalize(appliance_dir).unwrap_or_else(|_| appliance_dir.to_path_buf());
    let table = LOCKS.get_or_init(|| Mutex::new(BTreeMap::new()));
    let mut guard = table
        .lock()
        .map_err(|_| "IAM state lock table poisoned".to_owned())?;
    Ok(Arc::clone(
        guard.entry(key).or_insert_with(|| Arc::new(Mutex::new(()))),
    ))
}

/// Serializes IAM state read-modify-write operations both across threads in
/// this process and across separate `pqvcs-appliance` processes via an
/// exclusive lock file in `appliance_dir`.
pub(super) fn with_iam_state_lock<T>(
    appliance_dir: &Path,
    f: impl FnOnce() -> Result<T, String>,
) -> Result<T, String> {
    let dir_mutex = iam_dir_mutex(appliance_dir)?;
    let _in_process_guard = dir_mutex
        .lock()
        .map_err(|_| "IAM state mutex poisoned".to_owned())?;
    let lock_path = appliance_dir.join(IAM_STATE_LOCK_FILE);
    let lock_file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|err| format!("open IAM lock {}: {err}", lock_path.display()))?;
    lock_file
        .lock()
        .map_err(|err| format!("lock IAM state {}: {err}", lock_path.display()))?;
    let result = f();
    drop(lock_file);
    result
}

/// Loads `iam-state.json` from `appliance_dir`.
pub fn load_iam_state(appliance_dir: &Path) -> Result<ApplianceIamState, String> {
    let path = appliance_dir.join(IAM_STATE_FILE);
    let bytes = fs::read(&path).map_err(|err| format!("read {}: {err}", path.display()))?;
    let val: Value =
        serde_json::from_slice(&bytes).map_err(|err| format!("parse {}: {err}", path.display()))?;
    ApplianceIamState::from_json(&val)
}

/// Saves `iam-state.json` atomically to `appliance_dir`.
pub fn save_iam_state(appliance_dir: &Path, state: &ApplianceIamState) -> Result<(), String> {
    let path = appliance_dir.join(IAM_STATE_FILE);
    let bytes = serde_json::to_vec_pretty(&state.to_json())
        .map_err(|err| format!("serialize iam-state.json: {err}"))?;
    write_file_atomic(&path, &bytes, false)
}

/// Registers an additional repository under an existing single-tenant appliance,
/// updating `iam-state.json`, `service-config.json`, and writing a signed
/// enrollment bundle under `repos/<repository_id>/enrollment-bundle.txt`.
pub fn register_repository(
    appliance_dir: &Path,
    opts: &RegisterRepoOptions,
) -> Result<RegisteredRepository, String> {
    register_repository_with_actor(appliance_dir, opts, "appliance-operator")
}

pub(super) fn register_repository_with_actor(
    appliance_dir: &Path,
    opts: &RegisterRepoOptions,
    actor: &str,
) -> Result<RegisteredRepository, String> {
    with_iam_state_lock(appliance_dir, || {
        register_repository_locked(appliance_dir, opts, actor)
    })
}

fn register_repository_locked(
    appliance_dir: &Path,
    opts: &RegisterRepoOptions,
    actor: &str,
) -> Result<RegisteredRepository, String> {
    let mut state = load_iam_state(appliance_dir)?;
    let team_id = decode_fixed_hex::<16>(&state.team_id_hex, "team_id_hex")?;
    let witness_roster_digest = decode_fixed_hex::<48>(
        &state.witness_roster_digest_hex,
        "witness_roster_digest_hex",
    )?;

    let repository_id = match opts.repository_id {
        Some(v) => v,
        None => random_bytes::<16>()?,
    };
    let repo_hex = hex::encode(repository_id);
    if state
        .repositories
        .iter()
        .any(|r| r.repository_id_hex.eq_ignore_ascii_case(&repo_hex))
    {
        return Err(format!("repository `{repo_hex}` is already registered"));
    }

    let verified_license =
        load_and_authorize_appliance_license(appliance_dir, team_id, opts.now_ms)
            .map_err(|err| err.to_string())?;
    let active_repos = state.repositories.len() as u64;
    let max_repos = verified_license.payload().max_repos;
    if active_repos >= max_repos {
        return Err(LicenseError::QuotaExceeded {
            resource: "repositories",
            active: active_repos,
            limit: max_repos,
        }
        .to_string());
    }
    let authority_journal_id = match opts.authority_journal_id {
        Some(v) => v,
        None => random_bytes::<16>()?,
    };
    let target_log_id = match opts.target_log_id {
        Some(v) => v,
        None => random_bytes::<16>()?,
    };

    let repo_identity = HostedRepositoryIdentity::new(
        repository_id,
        opts.repository_format,
        opts.repository_hash_algorithm.as_bytes().to_vec(),
        opts.repository_signature_profile.as_bytes().to_vec(),
    )
    .map_err(|err| format!("invalid repository identity: {err}"))?;
    let core_scope = CoreScope::new(
        team_id,
        repo_identity.clone(),
        authority_journal_id,
        target_log_id,
        opts.target.as_bytes().to_vec(),
    )
    .map_err(|err| format!("invalid core scope: {err}"))?;
    let scope_digest = crate::hosted_scope_digest(&core_scope)
        .map_err(|err| format!("compute scope digest: {err}"))?;

    let sec_text = fs::read_to_string(appliance_dir.join("keys").join("publisher.key"))
        .map_err(|err| format!("read keys/publisher.key: {err}"))?;
    let (_secret, publisher_pair) = SecretKey::from_text_with_key_pair(&sec_text)
        .map_err(|err| format!("parse keys/publisher.key: {err}"))?;
    let publisher_pub_bytes = PublicKeyFile {
        key: publisher_pair.public().clone(),
    }
    .encode()
    .map_err(|err| format!("encode publisher public key: {err}"))?;

    let ca_der = fs::read(appliance_dir.join("tls").join("ca.der"))
        .map_err(|err| format!("read tls/ca.der: {err}"))?;
    let svc_cert = fs::read(appliance_dir.join("tls").join("service.der"))
        .map_err(|err| format!("read tls/service.der: {err}"))?;
    let svc_leaf = cert_digest(&svc_cert);

    let allowed_classes: BTreeSet<EvidenceClass> = [
        EvidenceClass::EnrollmentMetadata,
        EvidenceClass::PolicyReleases,
        EvidenceClass::AcceptedProofBytes,
        EvidenceClass::AcwEvidence,
        EvidenceClass::WitnessEvidence,
        EvidenceClass::DependencyObjects,
        EvidenceClass::RefusalReports,
        EvidenceClass::GitMappingObservations,
        EvidenceClass::ReviewEvents,
    ]
    .into_iter()
    .collect();
    let all_grants: BTreeSet<HostedGrant> = [
        HostedGrant::EnrolledReader,
        HostedGrant::PolicyPublisher,
        HostedGrant::WitnessSubmitter,
        HostedGrant::EvidenceWriter,
        HostedGrant::EvidenceReader,
        HostedGrant::Exporter,
        HostedGrant::Reviewer,
        HostedGrant::RetentionAdministrator,
        HostedGrant::AuditReader,
    ]
    .into_iter()
    .collect();

    let bundle_payload = EnrollmentBundlePayload {
        team_id,
        repository_id: Some(repository_id),
        authority_journal_id,
        target_log_id,
        target: opts.target.as_bytes().to_vec(),
        trusted_policy_publisher: *publisher_pair.key_id().as_bytes(),
        publisher_public_key: publisher_pub_bytes,
        witness_roster_digest,
        requested_grants: all_grants,
        transfer_choices: TransferChoices {
            policy_distribution: true,
            witness_operations: true,
            evidence_retention: true,
            review_sharing: true,
        },
        selected_evidence: allowed_classes,
        retention_terms: RetentionTerms {
            retention_ms: DEFAULT_RETENTION_MS,
            cancellation_export_ms: DEFAULT_CANCEL_EXPORT_MS,
        },
        endpoint: state.service_endpoint.clone(),
        service_identity: state.service_identity.clone(),
        ca_cert_der: ca_der,
        service_leaf_digest: svc_leaf,
    };
    let preview = bundle_payload
        .to_preview(repo_identity)
        .map_err(|err| format!("build enrollment preview: {err}"))?;
    let preview_bytes = preview
        .encode_vec()
        .map_err(|err| format!("encode enrollment preview: {err}"))?;
    let preview_digest = preview
        .digest()
        .map_err(|err| format!("compute preview digest: {err}"))?;

    let preview_rel = format!("repos/{repo_hex}/bootstrap-preview.bin");
    let bundle_rel = format!("repos/{repo_hex}/enrollment-bundle.txt");
    write_file(&appliance_dir.join(&preview_rel), &preview_bytes, false)?;

    let canonical_bundle_bytes = bundle_payload
        .canonical_bytes()
        .map_err(|err| format!("canonicalize enrollment bundle: {err}"))?;
    let bundle_sig = publisher_pair
        .sign(&canonical_bundle_bytes)
        .map_err(|err| format!("sign enrollment bundle: {err}"))?;
    let signed_bundle = SignedEnrollmentBundle {
        payload: bundle_payload,
        signature_algorithm: publisher_pair.alg().id().to_vec(),
        signature: bundle_sig.bytes().to_vec(),
    };
    let bundle_text = signed_bundle
        .encode_text()
        .map_err(|err| format!("encode signed enrollment bundle: {err}"))?;
    write_file(
        &appliance_dir.join(&bundle_rel),
        bundle_text.as_bytes(),
        false,
    )?;

    // Update service-config.json with the new scope and bootstrapEnrollment entry.
    let mut svc_cfg = load_service_config_json(appliance_dir)?;
    let scope_json = json!({
        "teamHex": state.team_id_hex,
        "repositoryHex": repo_hex,
        "repositoryFormat": opts.repository_format,
        "repositoryHashAlgorithm": opts.repository_hash_algorithm,
        "repositorySignatureProfile": opts.repository_signature_profile,
        "authorityJournalHex": hex::encode(authority_journal_id),
        "targetLogHex": hex::encode(target_log_id),
        "target": opts.target,
    });
    let tls_scope_json = json!({
        "teamHex": state.team_id_hex,
        "repositoryHex": repo_hex,
        "authorityJournalHex": hex::encode(authority_journal_id),
        "targetLogHex": hex::encode(target_log_id),
        "target": opts.target,
    });
    if let Some(scopes) = svc_cfg.get_mut("scopes").and_then(Value::as_array_mut) {
        scopes.push(scope_json);
    }
    if let Some(peers) = svc_cfg
        .get_mut("tls")
        .and_then(|t| t.get_mut("peers"))
        .and_then(Value::as_array_mut)
    {
        for peer in peers.iter_mut() {
            let is_bootstrap_peer = peer
                .get("identity")
                .and_then(Value::as_str)
                .is_some_and(|id| !id.starts_with("oidc-"));
            if is_bootstrap_peer
                && let Some(peer_scopes) = peer.get_mut("scopes").and_then(Value::as_array_mut)
            {
                peer_scopes.push(tls_scope_json.clone());
            }
        }
    }
    let req_id = random_bytes::<16>()?;
    let existing_identities: Vec<Value> = svc_cfg
        .get("tls")
        .and_then(|t| t.get("peers"))
        .and_then(Value::as_array)
        .map(|peers| {
            peers
                .iter()
                .filter_map(|p| p.get("identity").and_then(Value::as_str))
                .filter(|id| !id.starts_with("oidc-"))
                .map(|id| Value::String(id.to_owned()))
                .collect()
        })
        .unwrap_or_default();
    let new_enrollment = json!({
        "previewFile": preview_rel,
        "actor": "appliance-operator.ordinality.local",
        "requestIdHex": hex::encode(req_id),
        "identities": existing_identities,
    });
    if let Some(obj) = svc_cfg.as_object_mut() {
        let updated = match obj.remove("bootstrapEnrollment") {
            Some(Value::Array(mut arr)) => {
                arr.push(new_enrollment);
                Value::Array(arr)
            }
            Some(single) => Value::Array(vec![single, new_enrollment]),
            None => Value::Array(vec![new_enrollment]),
        };
        obj.insert("bootstrapEnrollment".to_owned(), updated);
    }
    save_service_config_json(appliance_dir, &svc_cfg)?;

    let record = RegisteredRepository {
        repository_id_hex: repo_hex,
        authority_journal_id_hex: hex::encode(authority_journal_id),
        target_log_id_hex: hex::encode(target_log_id),
        target: opts.target.clone(),
        repository_format: opts.repository_format,
        repository_hash_algorithm: opts.repository_hash_algorithm.clone(),
        repository_signature_profile: opts.repository_signature_profile.clone(),
        enrollment_bundle_file: bundle_rel,
        preview_file: preview_rel,
        preview_digest_hex: hex::encode(preview_digest),
        scope_digest_hex: hex::encode(scope_digest),
        added_at_ms: opts.now_ms,
    };
    state.repositories.push(record.clone());
    save_iam_state(appliance_dir, &state)?;

    let exporter = iam_audit_exporter(appliance_dir, &state.audit_jsonl_file);
    exporter.append_governance_event(
        opts.now_ms,
        actor,
        &scope_digest,
        "repo-register",
        "host-accepted",
    )?;
    Ok(record)
}

/// Configures OIDC identity provider verification and group-to-`HostedGrant` RBAC
/// mappings on the appliance.
pub fn configure_oidc(appliance_dir: &Path, config: OidcConfig, now_ms: u64) -> Result<(), String> {
    configure_oidc_with_actor(appliance_dir, config, now_ms, "appliance-operator")
}

pub(super) fn configure_oidc_with_actor(
    appliance_dir: &Path,
    config: OidcConfig,
    now_ms: u64,
    actor: &str,
) -> Result<(), String> {
    config.validate()?;
    with_iam_state_lock(appliance_dir, || {
        let mut state = load_iam_state(appliance_dir)?;
        let scope_digest = primary_scope_digest(&state)?;
        state.oidc = Some(config);
        save_iam_state(appliance_dir, &state)?;

        let exporter = iam_audit_exporter(appliance_dir, &state.audit_jsonl_file);
        exporter.append_governance_event(
            now_ms,
            actor,
            &scope_digest,
            "oidc-configure",
            "host-accepted",
        )?;
        Ok(())
    })
}

/// Exchanges an OIDC ID token for short-lived per-user mTLS credentials bound
/// to the verified OIDC subject and mapped `HostedGrant` roles.
///
/// JWT verification and RBAC group resolution run outside the IAM state lock so
/// concurrent worker threads execute CPU work in parallel; only the durable
/// read-modify-write section (`next_cert_serial`, `service-config.json`,
/// `iam-state.json`, and SIEM JSONL append) holds the IAM lock.
pub fn exchange_oidc_token(
    appliance_dir: &Path,
    id_token: &str,
    requested_repo_id: Option<&str>,
    now_ms: u64,
) -> Result<OidcExchangeResult, String> {
    // Phase 1 (unlocked): read atomic snapshot of iam-state.json for OIDC config.
    let snapshot = load_iam_state(appliance_dir)?;
    let fallback_scope = primary_scope_digest(&snapshot)?;

    let Some(oidc) = snapshot.oidc.clone() else {
        let _ = with_iam_state_lock(appliance_dir, || {
            let exporter = iam_audit_exporter(appliance_dir, &snapshot.audit_jsonl_file);
            let _ = exporter.append_governance_event(
                now_ms,
                "anonymous",
                &fallback_scope,
                "oidc-login",
                "host-deny-scope",
            );
            Ok(())
        });
        return Err(
            "host-deny-scope: OIDC authentication is not configured on this appliance".to_owned(),
        );
    };

    // Phase 2 (unlocked): verify JWT signature/claims and resolve RBAC grants concurrently.
    let claims = match verify_oidc_jwt(id_token, &oidc, now_ms / 1000) {
        Ok(c) => c,
        Err(err) => {
            let _ = with_iam_state_lock(appliance_dir, || {
                let exporter = iam_audit_exporter(appliance_dir, &snapshot.audit_jsonl_file);
                let _ = exporter.append_governance_event(
                    now_ms,
                    "unverified-oidc",
                    &fallback_scope,
                    "oidc-login",
                    "host-deny-scope",
                );
                Ok(())
            });
            return Err(format!("host-deny-scope: {err}"));
        }
    };

    let (grants, allowed_repo_filter) =
        match resolve_grants_for_groups(&oidc, &claims.groups, requested_repo_id) {
            Ok(res) => res,
            Err(err) => {
                let _ = with_iam_state_lock(appliance_dir, || {
                    let exporter = iam_audit_exporter(appliance_dir, &snapshot.audit_jsonl_file);
                    let _ = exporter.append_governance_event(
                        now_ms,
                        &claims.subject,
                        &fallback_scope,
                        "oidc-login",
                        "host-deny-scope",
                    );
                    Ok(())
                });
                return Err(err);
            }
        };

    let grant_names: Vec<String> = grants
        .iter()
        .map(|g| hosted_grant_name(*g).to_owned())
        .collect();

    // Load appliance CA and generate per-user secret outside the IAM lock so
    // concurrent workers do not hold the lock during disk reads or CSPRNG calls.
    let ca_der = fs::read(appliance_dir.join("tls").join("ca.der"))
        .map_err(|err| format!("read tls/ca.der: {err}"))?;
    let ca_key_der = fs::read(appliance_dir.join("tls").join("ca.key.der"))
        .map_err(|err| format!("read tls/ca.key.der: {err}"))?;
    let ca = ApplianceCa::from_pkcs8_and_der("ordinality-appliance-ca", ca_der, &ca_key_der)?;
    let peer_secret = random_bytes::<32>()?;

    // Phase 3 (locked): serialize read-modify-write over iam-state.json,
    // next_cert_serial, service-config.json, and SIEM JSONL appends.
    let (
        peer_identity,
        leaf_digest_hex,
        repo_ids,
        expires_at_ms,
        client_cert_der,
        client_key_pkcs8,
    ) = with_iam_state_lock(appliance_dir, || {
        let mut state = load_iam_state(appliance_dir)?;
        let exporter = iam_audit_exporter(appliance_dir, &state.audit_jsonl_file);
        let lock_fallback_scope = primary_scope_digest(&state)?;
        let Some(current_oidc) = state.oidc.clone() else {
            let _ = exporter.append_governance_event(
                now_ms,
                &claims.subject,
                &lock_fallback_scope,
                "oidc-login",
                "host-deny-scope",
            );
            return Err(
                "host-deny-scope: OIDC authentication is not configured on this appliance"
                    .to_owned(),
            );
        };

        // Determine the exact repositories this user's credential is scoped to.
        let authorized_repos: Vec<RegisteredRepository> = state
            .repositories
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
            .collect();

        if authorized_repos.is_empty() {
            let _ = exporter.append_governance_event(
                now_ms,
                &claims.subject,
                &lock_fallback_scope,
                "oidc-login",
                "host-deny-scope",
            );
            return Err(
                "host-deny-scope: no registered repository authorized for this OIDC user"
                    .to_owned(),
            );
        }

        let audit_scope =
            decode_fixed_hex::<48>(&authorized_repos[0].scope_digest_hex, "scope_digest_hex")?;

        let team_id = decode_fixed_hex::<16>(&state.team_id_hex, "team_id_hex")?;
        let verified_license =
            match load_and_authorize_appliance_license(appliance_dir, team_id, now_ms) {
                Ok(lic) => lic,
                Err(err) => {
                    let _ = exporter.append_governance_event(
                        now_ms,
                        &claims.subject,
                        &audit_scope,
                        "oidc-login",
                        "host-deny-license",
                    );
                    return Err(err.to_string());
                }
            };
        let active_subjects = active_oidc_subjects(&state, now_ms);
        let max_seats = verified_license.payload().max_seats;
        if !active_subjects.contains(claims.subject.as_str())
            && (active_subjects.len() as u64) >= max_seats
        {
            let err = LicenseError::QuotaExceeded {
                resource: "seats",
                active: active_subjects.len() as u64,
                limit: max_seats,
            };
            let _ = exporter.append_governance_event(
                now_ms,
                &claims.subject,
                &audit_scope,
                "oidc-login",
                "host-deny-license",
            );
            return Err(err.to_string());
        }

        let serial = state.next_cert_serial;
        state.next_cert_serial = state.next_cert_serial.saturating_add(1);
        let sanitized_sub = sanitize_identity_label(&claims.subject);
        let peer_identity = format!("oidc-{sanitized_sub}-{serial}.{}", state.service_identity);

        let not_before_secs = (now_ms / 1000).saturating_sub(60);
        let not_after_secs = (now_ms / 1000).saturating_add(current_oidc.cert_ttl_secs);
        let expires_at_ms = not_after_secs.saturating_mul(1000);

        let (client_cert_der, client_key_pkcs8, leaf_digest) = ca.mint_short_lived_client_leaf(
            &peer_identity,
            serial,
            not_before_secs,
            not_after_secs,
        )?;
        let leaf_digest_hex = hex::encode(leaf_digest);
        let secret_rel = format!("secrets/users/{}.secret", &leaf_digest_hex[..16]);
        write_file(&appliance_dir.join(&secret_rel), &peer_secret, true)?;

        let repo_ids: Vec<String> = authorized_repos
            .iter()
            .map(|r| r.repository_id_hex.clone())
            .collect();

        // Update service-config.json so the running/reloaded service admits this user's mTLS peer.
        let mut svc_cfg = load_service_config_json(appliance_dir)?;
        let expired_secret_files = prune_expired_credentials(&mut state, &mut svc_cfg, now_ms);
        let peer_scopes: Vec<Value> = authorized_repos
            .iter()
            .map(|r| {
                json!({
                    "teamHex": state.team_id_hex,
                    "repositoryHex": r.repository_id_hex,
                    "authorityJournalHex": r.authority_journal_id_hex,
                    "targetLogHex": r.target_log_id_hex,
                    "target": r.target,
                })
            })
            .collect();
        if let Some(peers) = svc_cfg
            .get_mut("tls")
            .and_then(|t| t.get_mut("peers"))
            .and_then(Value::as_array_mut)
        {
            peers.push(json!({
                "identity": peer_identity,
                "role": "client",
                "secretFile": secret_rel,
                "leafDigestsHex": [leaf_digest_hex],
                "scopes": peer_scopes,
            }));
        }
        save_service_config_json(appliance_dir, &svc_cfg)?;

        state.issued_credentials.push(IssuedUserCredential {
            subject: claims.subject.clone(),
            email: claims.email,
            peer_identity: peer_identity.clone(),
            leaf_digest_hex: leaf_digest_hex.clone(),
            secret_file: secret_rel,
            grants: grant_names.clone(),
            repository_ids: repo_ids.clone(),
            issued_at_ms: now_ms,
            expires_at_ms,
            revoked: false,
            revoked_at_ms: None,
        });
        save_iam_state(appliance_dir, &state)?;
        delete_expired_secret_files(appliance_dir, &expired_secret_files);

        exporter.append_governance_event(
            now_ms,
            &claims.subject,
            &audit_scope,
            "oidc-login",
            "host-accepted",
        )?;

        Ok((
            peer_identity,
            leaf_digest_hex,
            repo_ids,
            expires_at_ms,
            client_cert_der,
            client_key_pkcs8,
        ))
    })?;

    // Phase 4 (unlocked): format response payload after releasing the IAM lock.
    let credentials_conf = format!(
        "schema = pqvcs/hosted-client-credentials/v1\n\
         identity = {peer_identity}\n\
         peer_secret_hex = {}\n\
         cert_chain_der_hex = {}\n\
         private_key_pkcs8_der_hex = {}\n",
        hex::encode(peer_secret),
        hex::encode(&client_cert_der),
        hex::encode(&client_key_pkcs8),
    );

    Ok(OidcExchangeResult {
        subject: claims.subject,
        peer_identity,
        leaf_digest_hex,
        grants: grant_names,
        repository_ids: repo_ids,
        expires_at_ms,
        credentials_conf,
    })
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
    with_iam_state_lock(appliance_dir, || {
        revoke_user_credential_locked(appliance_dir, subject_or_identity, now_ms, actor)
    })
}

fn revoke_user_credential_locked(
    appliance_dir: &Path,
    subject_or_identity: &str,
    now_ms: u64,
    actor: Option<&str>,
) -> Result<RevokeUserResult, String> {
    let mut state = load_iam_state(appliance_dir)?;
    let mut revoked_identities = Vec::new();
    let mut revoked_leaf_digests_hex = Vec::new();

    for cred in &mut state.issued_credentials {
        if !cred.revoked
            && cred.expires_at_ms > now_ms
            && (cred.subject == subject_or_identity
                || cred
                    .email
                    .as_deref()
                    .is_some_and(|e| e.eq_ignore_ascii_case(subject_or_identity))
                || cred.peer_identity == subject_or_identity
                || cred
                    .leaf_digest_hex
                    .eq_ignore_ascii_case(subject_or_identity))
        {
            cred.revoked = true;
            cred.revoked_at_ms = Some(now_ms);
            revoked_identities.push(cred.peer_identity.clone());
            revoked_leaf_digests_hex.push(cred.leaf_digest_hex.clone());
        }
    }

    if revoked_identities.is_empty() {
        return Err(format!(
            "no active credential found matching `{subject_or_identity}`"
        ));
    }

    let mut svc_cfg = load_service_config_json(appliance_dir)?;
    if let Some(tls) = svc_cfg.get_mut("tls") {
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
    let expired_secret_files = prune_expired_credentials(&mut state, &mut svc_cfg, now_ms);
    save_service_config_json(appliance_dir, &svc_cfg)?;
    save_iam_state(appliance_dir, &state)?;
    delete_expired_secret_files(appliance_dir, &expired_secret_files);

    let scope_digest = primary_scope_digest(&state)?;
    let principal = match actor {
        Some(a) => format!("{a}:{subject_or_identity}"),
        None => subject_or_identity.to_owned(),
    };
    let exporter = iam_audit_exporter(appliance_dir, &state.audit_jsonl_file);
    exporter.append_governance_event(
        now_ms,
        &principal,
        &scope_digest,
        "grant-revoke",
        "host-accepted",
    )?;

    Ok(RevokeUserResult {
        target: subject_or_identity.to_owned(),
        revoked_identities,
        revoked_leaf_digests_hex,
    })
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

fn prune_expired_credentials(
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

fn delete_expired_secret_files(appliance_dir: &Path, secret_files: &[String]) {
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

pub(super) fn primary_scope_digest(state: &ApplianceIamState) -> Result<[u8; 48], String> {
    let first = state
        .repositories
        .first()
        .ok_or_else(|| "iam-state.json contains no registered repositories".to_owned())?;
    decode_fixed_hex::<48>(&first.scope_digest_hex, "scope_digest_hex")
}

pub(super) fn iam_audit_exporter(
    appliance_dir: &Path,
    audit_jsonl_rel: &str,
) -> JsonlAuditExporter {
    let exporter = JsonlAuditExporter::new(appliance_dir.join(audit_jsonl_rel));
    match resolve_appliance_deployment_mode(appliance_dir) {
        Ok(mode) => exporter.with_deployment_mode(mode),
        Err(_) => exporter,
    }
}

pub(super) fn load_service_config_json(appliance_dir: &Path) -> Result<Value, String> {
    let path = appliance_dir.join("service-config.json");
    let bytes = fs::read(&path).map_err(|err| format!("read {}: {err}", path.display()))?;
    serde_json::from_slice(&bytes).map_err(|err| format!("parse {}: {err}", path.display()))
}

fn save_service_config_json(appliance_dir: &Path, val: &Value) -> Result<(), String> {
    let path = appliance_dir.join("service-config.json");
    let bytes = serde_json::to_vec_pretty(val)
        .map_err(|err| format!("serialize service-config.json: {err}"))?;
    write_file_atomic(&path, &bytes, false)
}

fn decode_fixed_hex<const N: usize>(raw: &str, field: &str) -> Result<[u8; N], String> {
    let bytes = hex::decode(raw).map_err(|_| format!("{field} must be valid hex"))?;
    let len = bytes.len();
    bytes
        .try_into()
        .map_err(|_| format!("{field} must be {N} bytes (got {len})"))
}

fn sanitize_identity_label(raw: &str) -> String {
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
