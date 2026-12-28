//! Isolated ML-DSA-87 license signing service with HSM/enclave abstraction
//! and sliding-window rate limiting for self-serve Pilot trials.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::sync::Mutex;

use pqvcs_hosted_service::license::{
    ApplianceLicensePayload, EnterpriseEntitlement, LicenseError, LicenseTier,
    SignedApplianceLicense,
};
use pqvcs_kernel::crypto::{KeyPair, PublicKey, SigAlgorithm};

/// 30-day Pilot trial duration in milliseconds.
pub const PILOT_DURATION_MS: u64 = 30 * 24 * 60 * 60 * 1000;
/// 365-day annual Team subscription duration in milliseconds.
pub const TEAM_ANNUAL_DURATION_MS: u64 = 365 * 24 * 60 * 60 * 1000;
/// Default 7-day post-expiry grace window in milliseconds.
pub const DEFAULT_GRACE_WINDOW_MS: u64 = 7 * 24 * 60 * 60 * 1000;
/// Maximum seats allowed on self-serve Pilot trials.
pub const PILOT_MAX_SEATS: u64 = 25;
/// Maximum repositories allowed on self-serve Pilot trials.
pub const PILOT_MAX_REPOS: u64 = 25;
/// Maximum seats allowed on self-serve Team licenses.
pub const TEAM_MAX_SEATS: u64 = 50;
/// Maximum repositories allowed on self-serve Team licenses.
pub const TEAM_MAX_REPOS: u64 = 50;

/// Isolation boundary for the ML-DSA-87 vendor signing key.
///
/// Production deployments implement this trait against a dedicated signing
/// enclave or hardware security module (HSM) over an authenticated internal
/// RPC channel so the web portal process never has access to raw signing key
/// bytes.
pub trait SigningEnclave: Send + Sync {
    /// Returns the ML-DSA-87 public key corresponding to the isolated signing key.
    fn issuer_public_key(&self) -> PublicKey;

    /// Signs a validated [`ApplianceLicensePayload`] inside the enclave boundary.
    fn sign_payload(
        &self,
        payload: ApplianceLicensePayload,
    ) -> Result<SignedApplianceLicense, EnclaveError>;
}

/// In-process enclave implementation backed by a held ML-DSA-87 [`KeyPair`]
/// for local development, staging, and offline integration tests.
pub struct LocalKeyEnclave {
    issuer: KeyPair,
}

impl LocalKeyEnclave {
    /// Wraps an ML-DSA-87 [`KeyPair`], rejecting non-ML-DSA-87 keys.
    pub fn new(issuer: KeyPair) -> Result<Self, EnclaveError> {
        if issuer.alg() != SigAlgorithm::MlDsa87 {
            return Err(EnclaveError::SigningFailed(
                LicenseError::UnsupportedAlgorithm.to_string(),
            ));
        }
        Ok(Self { issuer })
    }
}

impl SigningEnclave for LocalKeyEnclave {
    fn issuer_public_key(&self) -> PublicKey {
        self.issuer.public().clone()
    }

    fn sign_payload(
        &self,
        payload: ApplianceLicensePayload,
    ) -> Result<SignedApplianceLicense, EnclaveError> {
        SignedApplianceLicense::sign(payload, &self.issuer)
            .map_err(|err| EnclaveError::SigningFailed(err.to_string()))
    }
}

/// Errors returned by the isolated license signing service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnclaveError {
    /// Input parameter failed validation (e.g. bad `tenant_id_hex` or out-of-range seats).
    InvalidRequest(String),
    /// Self-serve Pilot rate limit was exceeded for this tenant or client key.
    RateLimited(String),
    /// Cryptographic signing inside the enclave failed.
    SigningFailed(String),
}

impl EnclaveError {
    /// Machine-readable diagnostic code.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidRequest(_) => "ERR_PORTAL_INVALID_REQUEST",
            Self::RateLimited(_) => "ERR_PORTAL_RATE_LIMITED",
            Self::SigningFailed(_) => "ERR_PORTAL_SIGNING_FAILED",
        }
    }
}

impl fmt::Display for EnclaveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRequest(msg) | Self::RateLimited(msg) | Self::SigningFailed(msg) => {
                write!(f, "{}: {msg}", self.code())
            }
        }
    }
}

impl std::error::Error for EnclaveError {}

/// Sliding-window rate-limit policy for self-serve 30-day Pilot trials.
#[derive(Debug, Clone, Copy)]
pub struct PilotRateLimitPolicy {
    /// Maximum Pilot licenses issued per `tenant_id` within `window_ms`.
    pub max_per_tenant: usize,
    /// Maximum Pilot licenses issued per client IP/key within `window_ms`.
    pub max_per_client: usize,
    /// Sliding window duration in milliseconds.
    pub window_ms: u64,
}

impl Default for PilotRateLimitPolicy {
    fn default() -> Self {
        Self {
            max_per_tenant: 1,
            max_per_client: 3,
            window_ms: 24 * 60 * 60 * 1000,
        }
    }
}

#[derive(Default)]
struct RateLimitState {
    by_tenant: BTreeMap<[u8; 16], VecDeque<u64>>,
    by_client: BTreeMap<String, VecDeque<u64>>,
}

/// Request to mint a 30-day self-serve Pilot license.
#[derive(Debug, Clone)]
pub struct PilotIssueRequest {
    /// Customer's 32-char lowercase hex `tenant_id` (`team_id_hex`).
    pub tenant_id_hex: String,
    /// Rate-limit key identifying the requester (e.g. client IP or email).
    pub client_key: String,
    /// Requested seats (clamped/validated against `1..=PILOT_MAX_SEATS`).
    pub max_seats: u64,
    /// Requested repositories (validated against `1..=PILOT_MAX_REPOS`).
    pub max_repos: u64,
}

/// Request to mint a paid Team license or seat-expansion renewal.
#[derive(Debug, Clone)]
pub struct TeamIssueRequest {
    /// Customer's 32-char lowercase hex `tenant_id` (`team_id_hex`).
    pub tenant_id_hex: String,
    /// Purchased seat limit (`1..=TEAM_MAX_SEATS`).
    pub max_seats: u64,
    /// Purchased repository limit (`1..=TEAM_MAX_REPOS`).
    pub max_repos: u64,
    /// Subscription validity duration in milliseconds (defaults to 365 days).
    pub duration_ms: u64,
    /// Optional extensible quota metadata (e.g. `max_witnesses`).
    pub extra_quotas: BTreeMap<String, u64>,
}

/// Policy-enforcing license signing service sitting in front of a [`SigningEnclave`].
pub struct IsolatedSigningService<E: SigningEnclave> {
    enclave: E,
    pilot_rate_limit: PilotRateLimitPolicy,
    rate_state: Mutex<RateLimitState>,
}

impl<E: SigningEnclave> IsolatedSigningService<E> {
    /// Creates a new signing service backed by `enclave`.
    pub fn new(enclave: E, pilot_rate_limit: PilotRateLimitPolicy) -> Self {
        Self {
            enclave,
            pilot_rate_limit,
            rate_state: Mutex::new(RateLimitState::default()),
        }
    }

    /// Returns the ML-DSA-87 issuer public key of the underlying enclave.
    pub fn issuer_public_key(&self) -> PublicKey {
        self.enclave.issuer_public_key()
    }

    /// Issues an instant 30-day Pilot license bound to `req.tenant_id_hex`
    /// after enforcing sliding-window rate limits.
    pub fn issue_pilot(
        &self,
        req: &PilotIssueRequest,
        now_ms: u64,
    ) -> Result<SignedApplianceLicense, EnclaveError> {
        let tenant_id = parse_tenant_id_hex(&req.tenant_id_hex)?;
        if req.max_seats == 0 || req.max_seats > PILOT_MAX_SEATS {
            return Err(EnclaveError::InvalidRequest(format!(
                "Pilot max_seats must be between 1 and {PILOT_MAX_SEATS}"
            )));
        }
        if req.max_repos == 0 || req.max_repos > PILOT_MAX_REPOS {
            return Err(EnclaveError::InvalidRequest(format!(
                "Pilot max_repos must be between 1 and {PILOT_MAX_REPOS}"
            )));
        }
        self.check_and_record_pilot_rate_limit(tenant_id, &req.client_key, now_ms)?;

        let payload = ApplianceLicensePayload {
            tenant_id,
            tier: LicenseTier::EnterprisePilot,
            max_seats: req.max_seats,
            max_repos: req.max_repos,
            issued_at_ms: now_ms,
            expires_at_ms: now_ms.saturating_add(PILOT_DURATION_MS),
            grace_window_ms: DEFAULT_GRACE_WINDOW_MS,
            entitlements: EnterpriseEntitlement::all_set(),
            extra_quotas: BTreeMap::new(),
        };
        self.enclave.sign_payload(payload)
    }

    /// Issues a paid Team license or seat-expansion renewal bound to
    /// `req.tenant_id_hex`, granting the four Team entitlements and excluding
    /// `enterprise-sla-support`.
    pub fn issue_team(
        &self,
        req: &TeamIssueRequest,
        now_ms: u64,
    ) -> Result<SignedApplianceLicense, EnclaveError> {
        let tenant_id = parse_tenant_id_hex(&req.tenant_id_hex)?;
        if req.max_seats == 0 || req.max_seats > TEAM_MAX_SEATS {
            return Err(EnclaveError::InvalidRequest(format!(
                "Team max_seats must be between 1 and {TEAM_MAX_SEATS} (contact enterprise@ordinality-labs.org for 50+ seats)"
            )));
        }
        if req.max_repos == 0 || req.max_repos > TEAM_MAX_REPOS {
            return Err(EnclaveError::InvalidRequest(format!(
                "Team max_repos must be between 1 and {TEAM_MAX_REPOS}"
            )));
        }
        let duration = if req.duration_ms == 0 {
            TEAM_ANNUAL_DURATION_MS
        } else {
            req.duration_ms
        };
        let payload = ApplianceLicensePayload {
            tenant_id,
            tier: LicenseTier::Team,
            max_seats: req.max_seats,
            max_repos: req.max_repos,
            issued_at_ms: now_ms,
            expires_at_ms: now_ms.saturating_add(duration),
            grace_window_ms: DEFAULT_GRACE_WINDOW_MS,
            entitlements: EnterpriseEntitlement::team_set(),
            extra_quotas: req.extra_quotas.clone(),
        };
        self.enclave.sign_payload(payload)
    }

    fn check_and_record_pilot_rate_limit(
        &self,
        tenant_id: [u8; 16],
        client_key: &str,
        now_ms: u64,
    ) -> Result<(), EnclaveError> {
        let mut state = self
            .rate_state
            .lock()
            .map_err(|_| EnclaveError::SigningFailed("rate limit state poisoned".to_owned()))?;
        let cutoff = now_ms.saturating_sub(self.pilot_rate_limit.window_ms);

        let tenant_hits = state.by_tenant.entry(tenant_id).or_default();
        while tenant_hits.front().is_some_and(|&ts| ts <= cutoff) {
            tenant_hits.pop_front();
        }
        if tenant_hits.len() >= self.pilot_rate_limit.max_per_tenant {
            return Err(EnclaveError::RateLimited(
                "Pilot trial rate limit reached for this tenant_id; wait for the cooldown window or upgrade to Team".to_owned(),
            ));
        }

        let client_hits = state.by_client.entry(client_key.to_owned()).or_default();
        while client_hits.front().is_some_and(|&ts| ts <= cutoff) {
            client_hits.pop_front();
        }
        if client_hits.len() >= self.pilot_rate_limit.max_per_client {
            return Err(EnclaveError::RateLimited(
                "Pilot trial rate limit reached for this client; try again later".to_owned(),
            ));
        }

        state
            .by_tenant
            .entry(tenant_id)
            .or_default()
            .push_back(now_ms);
        state
            .by_client
            .entry(client_key.to_owned())
            .or_default()
            .push_back(now_ms);
        Ok(())
    }
}

/// Validates and decodes a 32-character lowercase hex `tenant_id`.
pub fn parse_tenant_id_hex(input: &str) -> Result<[u8; 16], EnclaveError> {
    let trimmed = input.trim();
    if trimmed.len() != 32
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(EnclaveError::InvalidRequest(
            "tenant_id_hex must be 32 lowercase hex characters".to_owned(),
        ));
    }
    let bytes = hex::decode(trimmed)
        .map_err(|_| EnclaveError::InvalidRequest("invalid tenant_id_hex".to_owned()))?;
    let arr: [u8; 16] = bytes.try_into().map_err(|_| {
        EnclaveError::InvalidRequest("tenant_id_hex must decode to 16 bytes".to_owned())
    })?;
    if arr == [0u8; 16] {
        return Err(EnclaveError::InvalidRequest(
            "tenant_id_hex must be nonzero".to_owned(),
        ));
    }
    Ok(arr)
}
