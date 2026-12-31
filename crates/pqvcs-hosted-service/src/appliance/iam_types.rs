//! Persistent data types for appliance IAM state, repository registration,
//! issued per-user credentials, and OIDC token-exchange/revocation results.

use std::collections::HashSet;

use serde_json::{json, Value};

use super::oidc::OidcConfig;
use super::saml::SamlConfig;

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

/// Persistent pre-provisioned SCIM 2.0 user record stored in `iam-state.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScimUserRecord {
    /// Stable SCIM resource ID.
    pub id: String,
    /// Optional IdP-assigned external identifier (`externalId`).
    pub external_id: Option<String>,
    /// SCIM `userName` (typically email or UPN).
    pub user_name: String,
    /// Optional human-readable `displayName`.
    pub display_name: Option<String>,
    /// Primary email address.
    pub email: Option<String>,
    /// Whether the user is active (`false` blocks credential minting and revokes active certs).
    pub active: bool,
    /// Creation timestamp (Unix ms).
    pub created_at_ms: u64,
    /// Last modification timestamp (Unix ms).
    pub updated_at_ms: u64,
}

impl ScimUserRecord {
    /// Returns `true` when this SCIM user matches `subject` or `email`.
    #[must_use]
    pub fn matches_identity(&self, subject: &str, email: Option<&str>) -> bool {
        if self.id == subject
            || self.user_name.eq_ignore_ascii_case(subject)
            || self
                .external_id
                .as_deref()
                .is_some_and(|ext| ext == subject)
            || self
                .email
                .as_deref()
                .is_some_and(|em| em.eq_ignore_ascii_case(subject))
        {
            return true;
        }
        if let Some(em) = email
            && (self.user_name.eq_ignore_ascii_case(em)
                || self
                    .email
                    .as_deref()
                    .is_some_and(|u_em| u_em.eq_ignore_ascii_case(em)))
        {
            return true;
        }
        false
    }

    /// Serializes this SCIM user record to JSON.
    #[must_use]
    pub fn to_json(&self) -> Value {
        json!({
            "id": self.id,
            "external_id": self.external_id,
            "user_name": self.user_name,
            "display_name": self.display_name,
            "email": self.email,
            "active": self.active,
            "created_at_ms": self.created_at_ms,
            "updated_at_ms": self.updated_at_ms,
        })
    }

    /// Parses a SCIM user record from JSON.
    pub fn from_json(val: &Value) -> Result<Self, String> {
        let obj = val
            .as_object()
            .ok_or_else(|| "SCIM user record must be a JSON object".to_owned())?;
        let req_str = |k: &str| -> Result<String, String> {
            obj.get(k)
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
                .ok_or_else(|| format!("SCIM user record missing {k}"))
        };
        let opt_str = |k: &str| obj.get(k).and_then(Value::as_str).map(ToOwned::to_owned);
        Ok(Self {
            id: req_str("id")?,
            external_id: opt_str("external_id"),
            user_name: req_str("user_name")?,
            display_name: opt_str("display_name"),
            email: opt_str("email"),
            active: obj.get("active").and_then(Value::as_bool).unwrap_or(true),
            created_at_ms: obj
                .get("created_at_ms")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            updated_at_ms: obj
                .get("updated_at_ms")
                .and_then(Value::as_u64)
                .unwrap_or(0),
        })
    }
}

/// Hash-indexed view of SCIM user identifiers for O(1) amortized identity matching.
#[derive(Debug, Default)]
pub(super) struct ScimUserIdentityIndex<'a> {
    exact_ids: HashSet<&'a str>,
    lower_identities: HashSet<String>,
}

impl<'a> ScimUserIdentityIndex<'a> {
    /// Builds an identity index in a single pass over `records`.
    #[must_use]
    pub(super) fn from_records(records: &'a [ScimUserRecord]) -> Self {
        Self::from_users(records)
    }

    /// Builds an identity index in a single pass over `users`.
    #[must_use]
    pub(super) fn from_users(users: impl IntoIterator<Item = &'a ScimUserRecord>) -> Self {
        let iter = users.into_iter();
        let (lower_bound, _) = iter.size_hint();
        let cap = lower_bound.saturating_mul(2);
        let mut exact_ids = HashSet::with_capacity(cap);
        let mut lower_identities = HashSet::with_capacity(cap);
        for user in iter {
            exact_ids.insert(user.id.as_str());
            if let Some(ext) = user.external_id.as_deref() {
                exact_ids.insert(ext);
            }
            lower_identities.insert(user.user_name.to_ascii_lowercase());
            if let Some(em) = user.email.as_deref() {
                lower_identities.insert(em.to_ascii_lowercase());
            }
        }
        Self {
            exact_ids,
            lower_identities,
        }
    }

    /// Returns `true` when any indexed SCIM user matches `subject` or `email`
    /// under the same rules as [`ScimUserRecord::matches_identity`].
    #[must_use]
    pub(super) fn matches_identity(&self, subject: &str, email: Option<&str>) -> bool {
        if self.exact_ids.contains(subject) {
            return true;
        }
        if self.lower_identities.is_empty() {
            return false;
        }
        self.lower_identities
            .contains(&subject.to_ascii_lowercase())
            || email.is_some_and(|em| self.lower_identities.contains(&em.to_ascii_lowercase()))
    }
}

/// Persistent SCIM 2.0 group record stored in `iam-state.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScimGroupRecord {
    /// Stable SCIM resource ID.
    pub id: String,
    /// Optional IdP-assigned external identifier (`externalId`).
    pub external_id: Option<String>,
    /// Group `displayName` matched against `OidcGroupBinding.group`.
    pub display_name: String,
    /// Member user IDs / identifiers.
    pub members: Vec<String>,
    /// Creation timestamp (Unix ms).
    pub created_at_ms: u64,
    /// Last modification timestamp (Unix ms).
    pub updated_at_ms: u64,
}

impl ScimGroupRecord {
    /// Serializes this SCIM group record to JSON.
    #[must_use]
    pub fn to_json(&self) -> Value {
        json!({
            "id": self.id,
            "external_id": self.external_id,
            "display_name": self.display_name,
            "members": self.members,
            "created_at_ms": self.created_at_ms,
            "updated_at_ms": self.updated_at_ms,
        })
    }

    /// Parses a SCIM group record from JSON.
    pub fn from_json(val: &Value) -> Result<Self, String> {
        let obj = val
            .as_object()
            .ok_or_else(|| "SCIM group record must be a JSON object".to_owned())?;
        let req_str = |k: &str| -> Result<String, String> {
            obj.get(k)
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
                .ok_or_else(|| format!("SCIM group record missing {k}"))
        };
        let members = obj
            .get("members")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(ToOwned::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        Ok(Self {
            id: req_str("id")?,
            external_id: obj
                .get("external_id")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
            display_name: req_str("display_name")?,
            members,
            created_at_ms: obj
                .get("created_at_ms")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            updated_at_ms: obj
                .get("updated_at_ms")
                .and_then(Value::as_u64)
                .unwrap_or(0),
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
    /// Per-user short-lived mTLS credentials issued via OIDC or SAML login.
    pub issued_credentials: Vec<IssuedUserCredential>,
    /// Pre-provisioned SCIM 2.0 user directory entries.
    pub scim_users: Vec<ScimUserRecord>,
    /// Synced SCIM 2.0 group entries used for RBAC grant resolution.
    pub scim_groups: Vec<ScimGroupRecord>,
    /// Optional SAML 2.0 Service Provider configuration.
    pub saml: Option<SamlConfig>,
}

impl ApplianceIamState {
    /// Finds a SCIM user matching `subject` or `email`.
    #[must_use]
    pub(super) fn find_scim_user(
        &self,
        subject: &str,
        email: Option<&str>,
    ) -> Option<&ScimUserRecord> {
        self.scim_users
            .iter()
            .find(|u| u.matches_identity(subject, email))
    }

    /// Collects synced SCIM group `displayName`s for a user identified by `subject` / `email`.
    #[must_use]
    pub(super) fn scim_groups_for_user(&self, subject: &str, email: Option<&str>) -> Vec<String> {
        let matched_user = self.find_scim_user(subject, email);
        let mut out = Vec::new();
        for group in &self.scim_groups {
            let is_member = group.members.iter().any(|m| {
                m == subject
                    || m.eq_ignore_ascii_case(subject)
                    || email.is_some_and(|em| m.eq_ignore_ascii_case(em))
                    || matched_user.is_some_and(|u| {
                        m == &u.id
                            || m.eq_ignore_ascii_case(&u.user_name)
                            || u.external_id.as_deref().is_some_and(|ext| m == ext)
                            || u.email
                                .as_deref()
                                .is_some_and(|em| m.eq_ignore_ascii_case(em))
                    })
            });
            if is_member && !out.iter().any(|existing| existing == &group.display_name) {
                out.push(group.display_name.clone());
            }
        }
        out
    }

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
            "scim_users": self
                .scim_users
                .iter()
                .map(ScimUserRecord::to_json)
                .collect::<Vec<_>>(),
            "scim_groups": self
                .scim_groups
                .iter()
                .map(ScimGroupRecord::to_json)
                .collect::<Vec<_>>(),
            "saml": self.saml.as_ref().map(SamlConfig::to_json),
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
        let scim_users = match obj.get("scim_users") {
            Some(Value::Array(arr)) => arr
                .iter()
                .map(ScimUserRecord::from_json)
                .collect::<Result<Vec<_>, _>>()?,
            _ => Vec::new(),
        };
        let scim_groups = match obj.get("scim_groups") {
            Some(Value::Array(arr)) => arr
                .iter()
                .map(ScimGroupRecord::from_json)
                .collect::<Result<Vec<_>, _>>()?,
            _ => Vec::new(),
        };
        let saml = match obj.get("saml") {
            Some(Value::Null) | None => None,
            Some(v) => Some(SamlConfig::from_json(v)?),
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
            scim_users,
            scim_groups,
            saml,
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
