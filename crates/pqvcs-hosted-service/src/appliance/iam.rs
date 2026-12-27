//! Appliance IAM state: multi-repository registration, OIDC configuration,
//! per-user short-lived mTLS credential issuance, per-user revocation, and
//! tamper-evident SIEM JSONL audit export.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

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

use super::oidc::{hosted_grant_name, resolve_grants_for_groups, verify_oidc_jwt, OidcConfig};
use super::{
    random_bytes, write_file, ApplianceCa, DEFAULT_CANCEL_EXPORT_MS, DEFAULT_RETENTION_MS,
};
use crate::control_plane_audit::JsonlAuditExporter;

/// Schema version for `iam-state.json`.
pub const IAM_STATE_SCHEMA: &str = "pqvcs/appliance-iam-state/v1";

/// Default relative path for the SIEM JSONL audit log inside the appliance directory.
pub const DEFAULT_AUDIT_JSONL_REL: &str = "data/audit/events.jsonl";

/// Default relative path for the IAM state file inside the appliance directory.
pub const IAM_STATE_FILE: &str = "iam-state.json";

/// Metadata for a repository registered under a single-tenant appliance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredRepository {
    /// 32-char hex repository ID.
    pub repository_id_hex: String,
    /// 32-char hex authority journal ID.
    pub authority_journal_id_hex: String,
    /// 32-char hex target log ID.
    pub target_log_id_hex: String,
    /// Target ref (e.g. `"refs/heads/main"`).
    pub target: String,
    /// Repository format version.
    pub repository_format: u64,
    /// Repository object hash algorithm.
    pub repository_hash_algorithm: String,
    /// Repository signature profile.
    pub repository_signature_profile: String,
    /// Relative path to the signed enrollment bundle.
    pub enrollment_bundle_file: String,
    /// Relative path to the binary enrollment preview.
    pub preview_file: String,
    /// 96-char hex SHA-384 enrollment preview digest.
    pub preview_digest_hex: String,
    /// 96-char hex SHA-384 scope digest.
    pub scope_digest_hex: String,
    /// Unix timestamp in ms when this repository was registered.
    pub added_at_ms: u64,
}

impl RegisteredRepository {
    /// Serializes this repository record to JSON.
    #[must_use]
    pub fn to_json(&self) -> Value {
        json!({
            "repository_id_hex": self.repository_id_hex,
            "authority_journal_id_hex": self.authority_journal_id_hex,
            "target_log_id_hex": self.target_log_id_hex,
            "target": self.target,
            "repository_format": self.repository_format,
            "repository_hash_algorithm": self.repository_hash_algorithm,
            "repository_signature_profile": self.repository_signature_profile,
            "enrollment_bundle_file": self.enrollment_bundle_file,
            "preview_file": self.preview_file,
            "preview_digest_hex": self.preview_digest_hex,
            "scope_digest_hex": self.scope_digest_hex,
            "added_at_ms": self.added_at_ms,
        })
    }

    /// Parses a repository record from JSON.
    pub fn from_json(val: &Value) -> Result<Self, String> {
        let obj = val
            .as_object()
            .ok_or_else(|| "registered repository must be a JSON object".to_owned())?;
        let req_str = |k: &str| -> Result<String, String> {
            obj.get(k)
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
                .ok_or_else(|| format!("registered repository missing {k}"))
        };
        Ok(Self {
            repository_id_hex: req_str("repository_id_hex")?,
            authority_journal_id_hex: req_str("authority_journal_id_hex")?,
            target_log_id_hex: req_str("target_log_id_hex")?,
            target: req_str("target")?,
            repository_format: obj
                .get("repository_format")
                .and_then(Value::as_u64)
                .unwrap_or(1),
            repository_hash_algorithm: req_str("repository_hash_algorithm")?,
            repository_signature_profile: req_str("repository_signature_profile")?,
            enrollment_bundle_file: req_str("enrollment_bundle_file")?,
            preview_file: req_str("preview_file")?,
            preview_digest_hex: req_str("preview_digest_hex")?,
            scope_digest_hex: req_str("scope_digest_hex")?,
            added_at_ms: obj.get("added_at_ms").and_then(Value::as_u64).unwrap_or(0),
        })
    }
}

/// Record of a per-user short-lived mTLS credential minted via OIDC login.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuedUserCredential {
    /// OIDC `sub` claim.
    pub subject: String,
    /// Optional OIDC `email` claim.
    pub email: Option<String>,
    /// Assigned mTLS peer identity.
    pub peer_identity: String,
    /// 96-char hex SHA-384 digest of the minted client leaf certificate.
    pub leaf_digest_hex: String,
    /// Relative path to the 32-byte per-user peer secret file.
    pub secret_file: String,
    /// Granted `HostedGrant` names.
    pub grants: Vec<String>,
    /// Authorized 32-char hex repository IDs.
    pub repository_ids: Vec<String>,
    /// Issuance timestamp (Unix ms).
    pub issued_at_ms: u64,
    /// Expiration timestamp (Unix ms).
    pub expires_at_ms: u64,
    /// Whether this credential has been revoked.
    pub revoked: bool,
    /// Optional revocation timestamp (Unix ms).
    pub revoked_at_ms: Option<u64>,
}

impl IssuedUserCredential {
    /// Serializes this credential record to JSON.
    #[must_use]
    pub fn to_json(&self) -> Value {
        json!({
            "subject": self.subject,
            "email": self.email,
            "peer_identity": self.peer_identity,
            "leaf_digest_hex": self.leaf_digest_hex,
            "secret_file": self.secret_file,
            "grants": self.grants,
            "repository_ids": self.repository_ids,
            "issued_at_ms": self.issued_at_ms,
            "expires_at_ms": self.expires_at_ms,
            "revoked": self.revoked,
            "revoked_at_ms": self.revoked_at_ms,
        })
    }

    /// Parses a credential record from JSON.
    pub fn from_json(val: &Value) -> Result<Self, String> {
        let obj = val
            .as_object()
            .ok_or_else(|| "issued credential must be a JSON object".to_owned())?;
        let req_str = |k: &str| -> Result<String, String> {
            obj.get(k)
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
                .ok_or_else(|| format!("issued credential missing {k}"))
        };
        let str_vec = |k: &str| -> Vec<String> {
            obj.get(k)
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(ToOwned::to_owned)
                        .collect()
                })
                .unwrap_or_default()
        };
        Ok(Self {
            subject: req_str("subject")?,
            email: obj
                .get("email")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
            peer_identity: req_str("peer_identity")?,
            leaf_digest_hex: req_str("leaf_digest_hex")?,
            secret_file: req_str("secret_file")?,
            grants: str_vec("grants"),
            repository_ids: str_vec("repository_ids"),
            issued_at_ms: obj.get("issued_at_ms").and_then(Value::as_u64).unwrap_or(0),
            expires_at_ms: obj
                .get("expires_at_ms")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            revoked: obj.get("revoked").and_then(Value::as_bool).unwrap_or(false),
            revoked_at_ms: obj.get("revoked_at_ms").and_then(Value::as_u64),
        })
    }
}

/// Persistent IAM state stored in `<appliance_dir>/iam-state.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplianceIamState {
    /// Schema identifier (`IAM_STATE_SCHEMA`).
    pub schema: String,
    /// 32-char hex team/tenant ID shared across repositories in this single-tenant appliance.
    pub team_id_hex: String,
    /// Public host:port endpoint of the hosted service.
    pub service_endpoint: String,
    /// DNS/TLS identity of the hosted service.
    pub service_identity: String,
    /// Witness epoch 0 roster digest (96-char hex).
    pub witness_roster_digest_hex: String,
    /// Monotonic serial counter for newly minted per-user mTLS leaf certificates.
    pub next_cert_serial: u64,
    /// Relative path to the SIEM JSONL audit log file.
    pub audit_jsonl_file: String,
    /// Registered repositories under this appliance.
    pub repositories: Vec<RegisteredRepository>,
    /// Optional OIDC identity provider and RBAC configuration.
    pub oidc: Option<OidcConfig>,
    /// Per-user short-lived mTLS credentials issued via OIDC login.
    pub issued_credentials: Vec<IssuedUserCredential>,
}

impl ApplianceIamState {
    /// Serializes this IAM state to JSON.
    #[must_use]
    pub fn to_json(&self) -> Value {
        json!({
            "schema": self.schema,
            "team_id_hex": self.team_id_hex,
            "service_endpoint": self.service_endpoint,
            "service_identity": self.service_identity,
            "witness_roster_digest_hex": self.witness_roster_digest_hex,
            "next_cert_serial": self.next_cert_serial,
            "audit_jsonl_file": self.audit_jsonl_file,
            "repositories": self
                .repositories
                .iter()
                .map(RegisteredRepository::to_json)
                .collect::<Vec<_>>(),
            "oidc": self.oidc.as_ref().map(OidcConfig::to_json),
            "issued_credentials": self
                .issued_credentials
                .iter()
                .map(IssuedUserCredential::to_json)
                .collect::<Vec<_>>(),
        })
    }

    /// Parses an `ApplianceIamState` from JSON.
    pub fn from_json(val: &Value) -> Result<Self, String> {
        let obj = val
            .as_object()
            .ok_or_else(|| "iam-state.json must be a JSON object".to_owned())?;
        let req_str = |k: &str| -> Result<String, String> {
            obj.get(k)
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
                .ok_or_else(|| format!("iam-state.json missing {k}"))
        };
        let schema = req_str("schema")?;
        if schema != IAM_STATE_SCHEMA {
            return Err(format!("unsupported iam-state schema `{schema}`"));
        }
        let repositories = obj
            .get("repositories")
            .and_then(Value::as_array)
            .ok_or_else(|| "iam-state.json missing repositories array".to_owned())?
            .iter()
            .map(RegisteredRepository::from_json)
            .collect::<Result<Vec<_>, _>>()?;
        let oidc = match obj.get("oidc") {
            Some(Value::Null) | None => None,
            Some(v) => Some(OidcConfig::from_json(v)?),
        };
        let issued_credentials = match obj.get("issued_credentials") {
            Some(Value::Array(arr)) => arr
                .iter()
                .map(IssuedUserCredential::from_json)
                .collect::<Result<Vec<_>, _>>()?,
            _ => Vec::new(),
        };
        Ok(Self {
            schema,
            team_id_hex: req_str("team_id_hex")?,
            service_endpoint: req_str("service_endpoint")?,
            service_identity: req_str("service_identity")?,
            witness_roster_digest_hex: req_str("witness_roster_digest_hex")?,
            next_cert_serial: obj
                .get("next_cert_serial")
                .and_then(Value::as_u64)
                .unwrap_or(100),
            audit_jsonl_file: obj
                .get("audit_jsonl_file")
                .and_then(Value::as_str)
                .unwrap_or(DEFAULT_AUDIT_JSONL_REL)
                .to_owned(),
            repositories,
            oidc,
            issued_credentials,
        })
    }
}

/// Options for [`register_repository`].
#[derive(Debug, Clone)]
pub struct RegisterRepoOptions {
    /// Optional 16-byte repository ID (random if `None`).
    pub repository_id: Option<[u8; 16]>,
    /// Optional 16-byte authority journal ID (random if `None`).
    pub authority_journal_id: Option<[u8; 16]>,
    /// Optional 16-byte target log ID (random if `None`).
    pub target_log_id: Option<[u8; 16]>,
    /// Target ref (default `"refs/heads/main"`).
    pub target: String,
    /// Repository format version (default `1`).
    pub repository_format: u64,
    /// Repository object hash algorithm (default `"sha384"`).
    pub repository_hash_algorithm: String,
    /// Repository signature profile (default `"pqvcs-profile-default-v1"`).
    pub repository_signature_profile: String,
    /// Registration timestamp (Unix ms).
    pub now_ms: u64,
}

impl Default for RegisterRepoOptions {
    fn default() -> Self {
        Self {
            repository_id: None,
            authority_journal_id: None,
            target_log_id: None,
            target: "refs/heads/main".to_owned(),
            repository_format: 1,
            repository_hash_algorithm: "sha384".to_owned(),
            repository_signature_profile: "pqvcs-profile-default-v1".to_owned(),
            now_ms: super::DEFAULT_TRUSTED_TIME_LO_MS,
        }
    }
}

/// Result of exchanging an OIDC ID token for short-lived per-user mTLS credentials.
#[derive(Debug, Clone)]
pub struct OidcExchangeResult {
    /// Verified OIDC `sub` claim.
    pub subject: String,
    /// Assigned per-user peer TLS identity.
    pub peer_identity: String,
    /// 96-char hex SHA-384 digest of the minted client leaf certificate.
    pub leaf_digest_hex: String,
    /// Granted `HostedGrant` names.
    pub grants: Vec<String>,
    /// Authorized 32-char hex repository IDs.
    pub repository_ids: Vec<String>,
    /// Expiration timestamp (Unix ms).
    pub expires_at_ms: u64,
    /// Encoded `pqvcs/hosted-client-credentials/v1` file contents.
    pub credentials_conf: String,
}

/// Result of revoking a user's mTLS credentials.
#[derive(Debug, Clone)]
pub struct RevokeUserResult {
    /// Matched subject/identity query.
    pub target: String,
    /// Peer identities revoked.
    pub revoked_identities: Vec<String>,
    /// Client leaf certificate digests (96-char hex) added to `tls.revokedLeafDigestsHex`.
    pub revoked_leaf_digests_hex: Vec<String>,
}

/// Loads `iam-state.json` from `appliance_dir`.
pub fn load_iam_state(appliance_dir: &Path) -> Result<ApplianceIamState, String> {
    let path = appliance_dir.join(IAM_STATE_FILE);
    let bytes = fs::read(&path).map_err(|err| format!("read {}: {err}", path.display()))?;
    let val: Value =
        serde_json::from_slice(&bytes).map_err(|err| format!("parse {}: {err}", path.display()))?;
    ApplianceIamState::from_json(&val)
}

/// Saves `iam-state.json` to `appliance_dir`.
pub fn save_iam_state(appliance_dir: &Path, state: &ApplianceIamState) -> Result<(), String> {
    let path = appliance_dir.join(IAM_STATE_FILE);
    let bytes = serde_json::to_vec_pretty(&state.to_json())
        .map_err(|err| format!("serialize iam-state.json: {err}"))?;
    write_file(&path, &bytes, false)
}

/// Registers an additional repository under an existing single-tenant appliance,
/// updating `iam-state.json`, `service-config.json`, and writing a signed
/// enrollment bundle under `repos/<repository_id>/enrollment-bundle.txt`.
pub fn register_repository(
    appliance_dir: &Path,
    opts: &RegisterRepoOptions,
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

    let exporter = JsonlAuditExporter::new(appliance_dir.join(&state.audit_jsonl_file));
    exporter.append_governance_event(
        opts.now_ms,
        "appliance-operator",
        &scope_digest,
        "repo-register",
        "host-accepted",
    )?;
    Ok(record)
}

/// Configures OIDC identity provider verification and group-to-`HostedGrant` RBAC
/// mappings on the appliance.
pub fn configure_oidc(appliance_dir: &Path, config: OidcConfig, now_ms: u64) -> Result<(), String> {
    config.validate()?;
    let mut state = load_iam_state(appliance_dir)?;
    let scope_digest = primary_scope_digest(&state)?;
    state.oidc = Some(config);
    save_iam_state(appliance_dir, &state)?;

    let exporter = JsonlAuditExporter::new(appliance_dir.join(&state.audit_jsonl_file));
    exporter.append_governance_event(
        now_ms,
        "appliance-operator",
        &scope_digest,
        "oidc-configure",
        "host-accepted",
    )?;
    Ok(())
}

/// Exchanges an OIDC ID token for short-lived per-user mTLS credentials bound
/// to the verified OIDC subject and mapped `HostedGrant` roles.
pub fn exchange_oidc_token(
    appliance_dir: &Path,
    id_token: &str,
    requested_repo_id: Option<&str>,
    now_ms: u64,
) -> Result<OidcExchangeResult, String> {
    let mut state = load_iam_state(appliance_dir)?;
    let exporter = JsonlAuditExporter::new(appliance_dir.join(&state.audit_jsonl_file));
    let fallback_scope = primary_scope_digest(&state)?;

    let Some(oidc) = state.oidc.clone() else {
        let _ = exporter.append_governance_event(
            now_ms,
            "anonymous",
            &fallback_scope,
            "oidc-login",
            "host-deny-scope",
        );
        return Err(
            "host-deny-scope: OIDC authentication is not configured on this appliance".to_owned(),
        );
    };

    let claims = match verify_oidc_jwt(id_token, &oidc, now_ms / 1000) {
        Ok(c) => c,
        Err(err) => {
            let _ = exporter.append_governance_event(
                now_ms,
                "unverified-oidc",
                &fallback_scope,
                "oidc-login",
                "host-deny-scope",
            );
            return Err(format!("host-deny-scope: {err}"));
        }
    };

    let (grants, allowed_repo_filter) =
        match resolve_grants_for_groups(&oidc, &claims.groups, requested_repo_id) {
            Ok(res) => res,
            Err(err) => {
                let _ = exporter.append_governance_event(
                    now_ms,
                    &claims.subject,
                    &fallback_scope,
                    "oidc-login",
                    "host-deny-scope",
                );
                return Err(err);
            }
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
            &fallback_scope,
            "oidc-login",
            "host-deny-scope",
        );
        return Err(
            "host-deny-scope: no registered repository authorized for this OIDC user".to_owned(),
        );
    }

    let audit_scope =
        decode_fixed_hex::<48>(&authorized_repos[0].scope_digest_hex, "scope_digest_hex")?;

    // Reload appliance CA and mint a short-lived client certificate bound to the OIDC subject.
    let ca_der = fs::read(appliance_dir.join("tls").join("ca.der"))
        .map_err(|err| format!("read tls/ca.der: {err}"))?;
    let ca_key_der = fs::read(appliance_dir.join("tls").join("ca.key.der"))
        .map_err(|err| format!("read tls/ca.key.der: {err}"))?;
    let ca = ApplianceCa::from_pkcs8_and_der("ordinality-appliance-ca", ca_der, &ca_key_der)?;

    let serial = state.next_cert_serial;
    state.next_cert_serial = state.next_cert_serial.saturating_add(1);
    let sanitized_sub = sanitize_identity_label(&claims.subject);
    let peer_identity = format!("oidc-{sanitized_sub}-{serial}.{}", state.service_identity);

    let not_before_secs = (now_ms / 1000).saturating_sub(60);
    let not_after_secs = (now_ms / 1000).saturating_add(oidc.cert_ttl_secs);
    let expires_at_ms = not_after_secs.saturating_mul(1000);

    let (client_cert_der, client_key_pkcs8, leaf_digest) =
        ca.mint_short_lived_client_leaf(&peer_identity, serial, not_before_secs, not_after_secs)?;
    let leaf_digest_hex = hex::encode(leaf_digest);
    let peer_secret = random_bytes::<32>()?;
    let secret_rel = format!("secrets/users/{}.secret", &leaf_digest_hex[..16]);
    write_file(&appliance_dir.join(&secret_rel), &peer_secret, true)?;

    let grant_names: Vec<String> = grants
        .iter()
        .map(|g| hosted_grant_name(*g).to_owned())
        .collect();
    let repo_ids: Vec<String> = authorized_repos
        .iter()
        .map(|r| r.repository_id_hex.clone())
        .collect();

    // Update service-config.json so the running/reloaded service admits this user's mTLS peer.
    let mut svc_cfg = load_service_config_json(appliance_dir)?;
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

    exporter.append_governance_event(
        now_ms,
        &claims.subject,
        &audit_scope,
        "oidc-login",
        "host-accepted",
    )?;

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
    let mut state = load_iam_state(appliance_dir)?;
    let mut revoked_identities = Vec::new();
    let mut revoked_leaf_digests_hex = Vec::new();

    for cred in &mut state.issued_credentials {
        if !cred.revoked
            && (cred.subject == subject_or_identity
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
    save_service_config_json(appliance_dir, &svc_cfg)?;
    save_iam_state(appliance_dir, &state)?;

    let scope_digest = primary_scope_digest(&state)?;
    let exporter = JsonlAuditExporter::new(appliance_dir.join(&state.audit_jsonl_file));
    exporter.append_governance_event(
        now_ms,
        subject_or_identity,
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

fn primary_scope_digest(state: &ApplianceIamState) -> Result<[u8; 48], String> {
    let first = state
        .repositories
        .first()
        .ok_or_else(|| "iam-state.json contains no registered repositories".to_owned())?;
    decode_fixed_hex::<48>(&first.scope_digest_hex, "scope_digest_hex")
}

fn load_service_config_json(appliance_dir: &Path) -> Result<Value, String> {
    let path = appliance_dir.join("service-config.json");
    let bytes = fs::read(&path).map_err(|err| format!("read {}: {err}", path.display()))?;
    serde_json::from_slice(&bytes).map_err(|err| format!("parse {}: {err}", path.display()))
}

fn save_service_config_json(appliance_dir: &Path, val: &Value) -> Result<(), String> {
    let path = appliance_dir.join("service-config.json");
    let bytes = serde_json::to_vec_pretty(val)
        .map_err(|err| format!("serialize service-config.json: {err}"))?;
    write_file(&path, &bytes, false)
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
