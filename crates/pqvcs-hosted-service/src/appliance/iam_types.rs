//! Persistent data types for appliance IAM state, repository registration,
//! issued per-user credentials, and OIDC token-exchange/revocation results.

use serde_json::{json, Value};

use super::oidc::OidcConfig;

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

/// Options for [`super::iam::register_repository`].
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
