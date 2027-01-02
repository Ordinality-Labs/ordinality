//! Isolated self-serve billing, Stripe webhook verification, automated Pilot
//! trial issuance, and ML-DSA-87 offline license-signing service.
//!
//! Security boundary:
//! - Runs strictly outside the `ordinality.dev` Cloudflare Worker and outside
//!   customer self-hosted appliances.
//! - Holds the ML-DSA-87 vendor license issuer private key (loaded from a
//!   KMS/HSM-backed secret file) and mints canonical `pqvcs/appliance-license/v1`
//!   files via [`crate::license::SignedApplianceLicense::sign`].
//! - Customer appliances remain 100% offline with zero phone-home calls.

mod email;
mod gcs_store;
mod http;
mod journal;
mod portal_challenge;
mod portal_token;
mod service;
mod service_portal;
mod store;
mod store_atomic;
mod store_codec;
mod stripe;

use std::fmt;
use std::net::Ipv6Addr;
use std::path::PathBuf;

pub use email::{HttpPortalEmailSender, PortalEmailSender, UnconfiguredPortalEmailSender};
pub use gcs_store::GcsStoreConfig;
pub use http::BillingHttpServer;
pub use service::BillingService;
pub use stripe::{compute_stripe_signature, HttpStripeClient, StripeCheckoutParams, StripeClient};

/// List price per seat per month for the self-serve Team tier (billed annually).
pub const TEAM_PRICE_PER_SEAT_MONTHLY_USD: u64 = 49;
/// Maximum seats configurable in self-serve Team checkout.
pub(crate) const TEAM_MAX_SEATS: u64 = 50;
/// Maximum repositories configurable in self-serve Team checkout.
pub(crate) const TEAM_MAX_REPOS: u64 = 50;
/// Maximum seats granted by an automated 30-day Pilot license.
pub(crate) const PILOT_MAX_SEATS: u64 = 25;
/// Maximum repositories granted by an automated 30-day Pilot license.
pub(crate) const PILOT_MAX_REPOS: u64 = 25;
/// Default annual validity window for paid Team licenses (365 days in ms).
pub(crate) const TEAM_VALIDITY_MS: u64 = 365 * 24 * 60 * 60 * 1000;
/// Default Stripe webhook timestamp replay tolerance (5 minutes).
pub(crate) const DEFAULT_STRIPE_WEBHOOK_TOLERANCE_SECS: u64 = 300;
/// Default rate-limit cooldown between Pilot issuances per email or tenant (30 days in ms).
pub(crate) const DEFAULT_PILOT_RATE_LIMIT_MS: u64 = 30 * 24 * 60 * 60 * 1000;
/// Default lifetime of a signed customer portal bearer session token (1 hour).
pub(crate) const DEFAULT_PORTAL_TOKEN_TTL_SECS: u64 = 3600;
/// Default lifetime of a single-use portal email verification challenge (10 minutes).
pub(crate) const DEFAULT_PORTAL_CHALLENGE_TTL_SECS: u64 = 600;
/// Default maximum failed verification attempts before a portal challenge is invalidated.
pub(crate) const DEFAULT_PORTAL_CHALLENGE_MAX_ATTEMPTS: u32 = 5;
/// Default sliding window for per-email and per-tenant portal challenge rate limits (10 minutes).
pub(crate) const DEFAULT_PORTAL_CHALLENGE_RATE_LIMIT_WINDOW_SECS: u64 = 600;
/// Default maximum portal challenge initiations per email or tenant within the rate-limit window.
pub(crate) const DEFAULT_PORTAL_CHALLENGE_MAX_REQUESTS_PER_WINDOW: usize = 5;
/// Default maximum portal auth verification attempts per email or tenant within the window.
pub(crate) const DEFAULT_PORTAL_AUTH_MAX_ATTEMPTS_PER_WINDOW: usize = 10;
/// Default maximum challenge initiations per client IP within the rate-limit window.
pub(crate) const DEFAULT_PORTAL_CHALLENGE_MAX_REQUESTS_PER_IP_WINDOW: usize = 20;
/// Default maximum verification attempts per client IP within the rate-limit window.
pub(crate) const DEFAULT_PORTAL_AUTH_MAX_ATTEMPTS_PER_IP_WINDOW: usize = 40;
/// Uniform 401 message returned on any portal challenge/credential verification failure.
pub(crate) const PORTAL_AUTH_FAILED_MSG: &str =
    "invalid or expired portal authentication credentials";
/// Uniform 202 message returned on portal challenge initiation regardless of tenant existence.
pub(crate) const PORTAL_CHALLENGE_ACCEPTED_MSG: &str =
    "If the email and tenant ID match a billing account, a verification code has been sent.";
/// Message returned when a Pilot work-email verification challenge is sent.
pub(crate) const PILOT_CHALLENGE_ACCEPTED_MSG: &str =
    "A verification code has been sent to your work email address.";
/// Default number of appended journal records before compacting into a snapshot.
pub(crate) const DEFAULT_JOURNAL_COMPACT_ENTRIES: usize = 1024;
/// Default appended journal size in bytes (4 MiB) before compacting into a snapshot.
pub(crate) const DEFAULT_JOURNAL_COMPACT_BYTES: u64 = 4 * 1024 * 1024;

/// Free/consumer email domains rejected for automated Pilot work-email issuance.
const CONSUMER_EMAIL_DOMAINS: &[&str] = &[
    "gmail.com",
    "googlemail.com",
    "yahoo.com",
    "hotmail.com",
    "outlook.com",
    "live.com",
    "icloud.com",
    "me.com",
    "aol.com",
    "proton.me",
    "protonmail.com",
    "mailinator.com",
    "tempmail.com",
    "guerrillamail.com",
];

/// Configuration for [`BillingService`].
#[derive(Debug, Clone)]
pub struct BillingConfig {
    /// Stripe webhook signing secret (`whsec_...`).
    pub stripe_webhook_secret: String,
    /// Stripe Price ID for the Team annual per-seat subscription.
    pub stripe_team_price_id: String,
    /// HMAC-SHA256 secret used to sign customer portal bearer session tokens.
    pub portal_token_secret: String,
    /// Base URL of the public storefront (e.g. `https://ordinality.dev`).
    pub public_site_origin: String,
    /// Optional path to persist billing state JSON atomically.
    pub state_file: Option<PathBuf>,
    /// Optional durable Google Cloud Storage backend for multi-instance Cloud Run persistence.
    pub gcs_store: Option<GcsStoreConfig>,
    /// Webhook replay tolerance in seconds.
    pub webhook_tolerance_secs: u64,
    /// Cooldown in ms for repeated Pilot trial requests per email or tenant.
    pub pilot_rate_limit_ms: u64,
    /// Portal session token TTL in seconds.
    pub portal_token_ttl_secs: u64,
    /// Single-use portal email challenge TTL in seconds.
    pub portal_challenge_ttl_secs: u64,
    /// Maximum failed verification attempts before invalidating an active challenge.
    pub portal_challenge_max_attempts: u32,
    /// Sliding rate-limit window in seconds for portal challenge/auth requests.
    pub portal_challenge_rate_limit_window_secs: u64,
    /// Maximum portal challenge requests per email or tenant per window.
    pub portal_challenge_max_requests_per_window: usize,
    /// Maximum portal auth verification attempts per email or tenant per window.
    pub portal_auth_max_attempts_per_window: usize,
    /// Maximum challenge requests per client IP per window.
    pub portal_challenge_max_requests_per_ip_window: usize,
    /// Maximum verification attempts per client IP per window.
    pub portal_auth_max_attempts_per_ip_window: usize,
    /// Compact the sibling journal into an atomic snapshot after this many appended entries (`0` disables entry-count trigger).
    pub journal_compact_entries: usize,
    /// Compact the sibling journal into an atomic snapshot after this many appended bytes (`0` disables byte-size trigger).
    pub journal_compact_bytes: u64,
}

impl BillingConfig {
    /// Creates a configuration with sensible defaults for production or testing.
    pub fn new(
        stripe_webhook_secret: impl Into<String>,
        stripe_team_price_id: impl Into<String>,
        portal_token_secret: impl Into<String>,
    ) -> Self {
        Self {
            stripe_webhook_secret: stripe_webhook_secret.into(),
            stripe_team_price_id: stripe_team_price_id.into(),
            portal_token_secret: portal_token_secret.into(),
            public_site_origin: "https://ordinality.dev".to_owned(),
            state_file: None,
            gcs_store: None,
            webhook_tolerance_secs: DEFAULT_STRIPE_WEBHOOK_TOLERANCE_SECS,
            pilot_rate_limit_ms: DEFAULT_PILOT_RATE_LIMIT_MS,
            portal_token_ttl_secs: DEFAULT_PORTAL_TOKEN_TTL_SECS,
            portal_challenge_ttl_secs: DEFAULT_PORTAL_CHALLENGE_TTL_SECS,
            portal_challenge_max_attempts: DEFAULT_PORTAL_CHALLENGE_MAX_ATTEMPTS,
            portal_challenge_rate_limit_window_secs:
                DEFAULT_PORTAL_CHALLENGE_RATE_LIMIT_WINDOW_SECS,
            portal_challenge_max_requests_per_window:
                DEFAULT_PORTAL_CHALLENGE_MAX_REQUESTS_PER_WINDOW,
            portal_auth_max_attempts_per_window: DEFAULT_PORTAL_AUTH_MAX_ATTEMPTS_PER_WINDOW,
            portal_challenge_max_requests_per_ip_window:
                DEFAULT_PORTAL_CHALLENGE_MAX_REQUESTS_PER_IP_WINDOW,
            portal_auth_max_attempts_per_ip_window: DEFAULT_PORTAL_AUTH_MAX_ATTEMPTS_PER_IP_WINDOW,
            journal_compact_entries: DEFAULT_JOURNAL_COMPACT_ENTRIES,
            journal_compact_bytes: DEFAULT_JOURNAL_COMPACT_BYTES,
        }
    }
}

/// Errors returned by billing, webhook, pilot issuance, and portal operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BillingError {
    /// Invalid request parameter or validation error (HTTP 400).
    InvalidRequest(String),
    /// Authentication or Stripe webhook signature failure (HTTP 401).
    Unauthorized(String),
    /// Resource not found or not owned by caller (HTTP 404).
    NotFound(String),
    /// Conflicting or already-registered resource (HTTP 409).
    Conflict(String),
    /// Pilot rate limit exceeded (HTTP 429).
    RateLimited(String),
    /// Upstream Stripe API or internal signing/persistence failure (HTTP 502/500).
    Upstream(String),
}

impl BillingError {
    /// HTTP status code corresponding to this error.
    pub const fn http_status(&self) -> (u16, &'static str) {
        match self {
            Self::InvalidRequest(_) => (400, "Bad Request"),
            Self::Unauthorized(_) => (401, "Unauthorized"),
            Self::NotFound(_) => (404, "Not Found"),
            Self::Conflict(_) => (409, "Conflict"),
            Self::RateLimited(_) => (429, "Too Many Requests"),
            Self::Upstream(_) => (502, "Bad Gateway"),
        }
    }

    /// Stable machine-readable error code.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidRequest(_) => "ERR_BILLING_INVALID_REQUEST",
            Self::Unauthorized(_) => "ERR_BILLING_UNAUTHORIZED",
            Self::NotFound(_) => "ERR_BILLING_NOT_FOUND",
            Self::Conflict(_) => "ERR_BILLING_CONFLICT",
            Self::RateLimited(_) => "ERR_BILLING_RATE_LIMITED",
            Self::Upstream(_) => "ERR_BILLING_UPSTREAM",
        }
    }
}

impl fmt::Display for BillingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRequest(msg)
            | Self::Unauthorized(msg)
            | Self::NotFound(msg)
            | Self::Conflict(msg)
            | Self::RateLimited(msg)
            | Self::Upstream(msg) => write!(f, "{}: {msg}", self.code()),
        }
    }
}

impl std::error::Error for BillingError {}

/// Request payload to create a Stripe Checkout session for the Team tier.
#[derive(Debug, Clone)]
pub struct CheckoutRequest {
    /// Billing owner work email address.
    pub email: String,
    /// 32-char lowercase hex tenant ID (`team_id_hex` from `iam-state.json`).
    pub tenant_id_hex: String,
    /// Requested seat count (`1..=50`).
    pub max_seats: u64,
    /// Requested repository count (`1..=50`).
    pub max_repos: u64,
    /// Optional success redirect URL override.
    pub success_url: Option<String>,
    /// Optional cancel redirect URL override.
    pub cancel_url: Option<String>,
}

/// Result returned after creating a Stripe Checkout session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckoutSessionResult {
    /// Stripe Checkout Session ID (`cs_...`).
    pub session_id: String,
    /// Hosted Stripe Checkout URL.
    pub checkout_url: String,
    /// Annual total in USD (`max_seats * 49 * 12`).
    pub annual_total_usd: u64,
}

/// Request payload for automated 30-day Pilot trial license issuance.
#[derive(Debug, Clone)]
pub struct PilotTrialRequest {
    /// Verified work email address.
    pub work_email: String,
    /// 32-char lowercase hex tenant ID (`team_id_hex`).
    pub tenant_id_hex: String,
    /// Requested seat limit (capped at 25).
    pub max_seats: u64,
    /// Requested repository limit (capped at 25).
    pub max_repos: u64,
    /// Organization name for audit records.
    pub organization: String,
    /// Single-use verification code delivered to `work_email`.
    pub challenge_code: String,
}

/// Stored customer/subscription binding for portal lookups and renewals.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CustomerSubscriptionRecord {
    /// 32-char lowercase hex tenant ID.
    pub tenant_id_hex: String,
    /// Normalized lowercase billing owner email.
    pub billing_email: String,
    /// Stripe customer ID (`cus_...`), if provisioned through Stripe.
    pub stripe_customer_id: Option<String>,
    /// Stripe subscription ID (`sub_...`), if active.
    pub stripe_subscription_id: Option<String>,
    /// Active tier name (`enterprise-pilot` or `team`).
    pub tier: String,
    /// Latest Stripe subscription lifecycle status (`active`, `trialing`, `past_due`, `canceled`, etc.).
    pub subscription_status: String,
    /// Current licensed seat limit.
    pub max_seats: u64,
    /// Current licensed repository limit.
    pub max_repos: u64,
    /// Most recent license ID issued for this tenant.
    pub latest_license_id: String,
    /// Monotonic server-side session version incremented on sign-out or ownership change.
    pub session_version: u64,
}

/// Signed offline `license.txt` artifact stored for customer portal download.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuedLicenseRecord {
    /// Unique artifact identifier.
    pub license_id: String,
    /// 32-char lowercase hex tenant ID.
    pub tenant_id_hex: String,
    /// Billing owner email address.
    pub billing_email: String,
    /// Canonical tier (`enterprise-pilot` or `team`).
    pub tier: String,
    /// Licensed seat count.
    pub max_seats: u64,
    /// Licensed repository count.
    pub max_repos: u64,
    /// Issued timestamp in UTC epoch milliseconds.
    pub issued_at_ms: u64,
    /// Expiry timestamp in UTC epoch milliseconds.
    pub expires_at_ms: u64,
    /// Source trigger (`pilot-trial`, `checkout.session.completed`, etc.).
    pub source_event: String,
    /// Canonical ML-DSA-87 signed `pqvcs/appliance-license/v1` text file.
    pub license_text: String,
}

/// Outcome of handling a verified Stripe webhook event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WebhookOutcome {
    /// New license was signed and stored for the event.
    Issued(IssuedLicenseRecord),
    /// Event ID was already processed previously (idempotent no-op).
    Duplicate {
        /// Original Stripe event ID.
        event_id: String,
        /// Existing license ID associated with the event.
        license_id: String,
    },
    /// Valid signed event type that does not require license issuance.
    Ignored {
        /// Stripe event type.
        event_type: String,
    },
    /// Subscription status was updated in the store without minting a new license.
    StatusUpdated {
        /// Stripe event type (`customer.subscription.deleted`, `invoice.payment_failed`, etc.).
        event_type: String,
        /// Tenant ID whose subscription status was updated.
        tenant_id_hex: String,
        /// Recorded Stripe subscription status.
        subscription_status: String,
    },
}

/// The eight Stripe Subscription API lifecycle statuses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SubscriptionStatus {
    Incomplete,
    IncompleteExpired,
    Trialing,
    Active,
    PastDue,
    Canceled,
    Unpaid,
    Paused,
}

impl SubscriptionStatus {
    pub(crate) fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "incomplete" => Some(Self::Incomplete),
            "incomplete_expired" => Some(Self::IncompleteExpired),
            "trialing" => Some(Self::Trialing),
            "active" => Some(Self::Active),
            "past_due" => Some(Self::PastDue),
            "canceled" => Some(Self::Canceled),
            "unpaid" => Some(Self::Unpaid),
            "paused" => Some(Self::Paused),
            _ => None,
        }
    }

    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Incomplete => "incomplete",
            Self::IncompleteExpired => "incomplete_expired",
            Self::Trialing => "trialing",
            Self::Active => "active",
            Self::PastDue => "past_due",
            Self::Canceled => "canceled",
            Self::Unpaid => "unpaid",
            Self::Paused => "paused",
        }
    }

    /// Only `active` and `trialing` subscriptions are entitled to a minted Team license.
    pub(crate) const fn is_entitled(self) -> bool {
        matches!(self, Self::Active | Self::Trialing)
    }
}

/// Stored keyed-MAC portal email challenge record (never stores plaintext code).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PortalChallengeRecord {
    /// 32-char lowercase hex tenant ID.
    pub tenant_id_hex: String,
    /// Normalized lowercase billing owner email.
    pub billing_email: String,
    /// Hex-encoded HMAC-SHA256 digest of the challenge code bound to tenant and email.
    pub code_mac_hex: String,
    /// Issuance timestamp in Unix epoch seconds.
    pub issued_at_secs: u64,
    /// Expiration timestamp in Unix epoch seconds.
    pub expires_at_secs: u64,
    /// Count of failed verification attempts against this challenge.
    pub failed_attempts: u32,
}

/// Request to authenticate a billing owner for the customer license portal.
#[derive(Debug, Clone)]
pub struct PortalAuthRequest {
    /// Billing owner email address.
    pub email: String,
    /// 32-char lowercase hex tenant ID.
    pub tenant_id_hex: String,
    /// Single-use verification code delivered out-of-band to the billing owner email.
    pub challenge_code: String,
}

/// Authenticated customer portal session token response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortalAuthResult {
    /// Signed HMAC-SHA256 bearer token for subsequent portal API calls.
    pub access_token: String,
    /// Token expiration timestamp in Unix epoch seconds.
    pub expires_at_secs: u64,
    /// Authenticated tenant ID.
    pub tenant_id_hex: String,
    /// Authenticated billing owner email.
    pub email: String,
}

/// Result of creating a Stripe Customer Portal session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortalSessionResult {
    /// Hosted Stripe Customer Portal redirect URL.
    pub portal_url: String,
}

/// Validates and decodes a 32-char lowercase hex nonzero tenant ID.
pub(crate) fn parse_tenant_id_hex(raw: &str) -> Result<([u8; 16], String), BillingError> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.len() != 32
        || !trimmed
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(BillingError::InvalidRequest(
            "tenant_id_hex must be exactly 32 lowercase hex characters".to_owned(),
        ));
    }
    let bytes = hex::decode(&trimmed)
        .map_err(|_| BillingError::InvalidRequest("invalid tenant_id_hex".to_owned()))?;
    let arr: [u8; 16] = bytes.try_into().map_err(|_| {
        BillingError::InvalidRequest("tenant_id_hex must decode to 16 bytes".to_owned())
    })?;
    if arr == [0u8; 16] {
        return Err(BillingError::InvalidRequest(
            "tenant_id_hex must be nonzero".to_owned(),
        ));
    }
    Ok((arr, trimmed))
}

/// Maximum allowed total length of an email address (RFC 5321).
const MAX_EMAIL_LEN: usize = 254;
/// Maximum allowed length of an email local-part (RFC 5321).
const MAX_EMAIL_LOCAL_LEN: usize = 64;
/// Maximum allowed length of an email domain (RFC 5321 / DNS).
const MAX_EMAIL_DOMAIN_LEN: usize = 253;
/// Maximum allowed length of a single DNS domain label (RFC 1035).
const MAX_DNS_LABEL_LEN: usize = 63;

fn is_valid_email_local_byte(b: u8) -> bool {
    matches!(
        b,
        b'a'..=b'z'
            | b'0'..=b'9'
            | b'.'
            | b'+'
            | b'-'
            | b'_'
            | b'%'
            | b'!'
            | b'#'
            | b'$'
            | b'&'
            | b'\''
            | b'*'
            | b'='
            | b'?'
            | b'^'
            | b'~'
    )
}

fn is_valid_dns_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= MAX_DNS_LABEL_LEN
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
}

/// Validates an email address and optionally requires a non-consumer work domain.
pub(crate) fn validate_email(raw: &str, require_work_domain: bool) -> Result<String, BillingError> {
    if raw.chars().any(char::is_control) {
        return Err(BillingError::InvalidRequest(
            "email address format is invalid".to_owned(),
        ));
    }
    let normalized = raw.trim().to_ascii_lowercase();
    if normalized.len() > MAX_EMAIL_LEN {
        return Err(BillingError::InvalidRequest(
            "email address exceeds maximum allowed length".to_owned(),
        ));
    }
    let Some((local, domain)) = normalized.split_once('@') else {
        return Err(BillingError::InvalidRequest(
            "email must be a valid address containing `@`".to_owned(),
        ));
    };
    if local.is_empty()
        || local.len() > MAX_EMAIL_LOCAL_LEN
        || local.starts_with('.')
        || local.ends_with('.')
        || local.contains("..")
        || !local.bytes().all(is_valid_email_local_byte)
    {
        return Err(BillingError::InvalidRequest(
            "email address format is invalid".to_owned(),
        ));
    }
    if domain.is_empty()
        || domain.len() > MAX_EMAIL_DOMAIN_LEN
        || domain.contains('@')
        || !domain.contains('.')
        || !domain.split('.').all(is_valid_dns_label)
    {
        return Err(BillingError::InvalidRequest(
            "email address format is invalid".to_owned(),
        ));
    }
    if require_work_domain && CONSUMER_EMAIL_DOMAINS.contains(&domain) {
        return Err(BillingError::InvalidRequest(
            "automated 30-day Pilot trials require a verified work email domain".to_owned(),
        ));
    }
    Ok(normalized)
}

/// Maximum allowed length in bytes for a billing redirect URL.
const MAX_REDIRECT_URL_LEN: usize = 2048;

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedHttpOrigin {
    scheme: &'static str,
    host: String,
    port: u16,
}

impl ParsedHttpOrigin {
    fn default_port(&self) -> u16 {
        if self.scheme == "https" {
            443
        } else {
            80
        }
    }

    fn canonical(&self) -> String {
        if self.port == self.default_port() {
            format!("{}://{}", self.scheme, self.host)
        } else {
            format!("{}://{}:{}", self.scheme, self.host, self.port)
        }
    }
}

fn parse_http_scheme(raw: &str) -> Option<(&'static str, u16)> {
    if raw.eq_ignore_ascii_case("https") {
        Some(("https", 443))
    } else if raw.eq_ignore_ascii_case("http") {
        Some(("http", 80))
    } else {
        None
    }
}

fn parse_port(raw: &str) -> Option<u16> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port = raw.parse::<u16>().ok()?;
    (port != 0).then_some(port)
}

fn parse_authority(authority: &str, default_port: u16) -> Option<(String, u16)> {
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let (addr_str, after_bracket) = rest.split_once(']')?;
        let addr = addr_str.parse::<Ipv6Addr>().ok()?;
        let port = if after_bracket.is_empty() {
            default_port
        } else {
            let port_str = after_bracket.strip_prefix(':')?;
            parse_port(port_str)?
        };
        return Some((format!("[{addr}]"), port));
    }
    if authority.contains('[') || authority.contains(']') {
        return None;
    }
    let (host_raw, port) = match authority.split_once(':') {
        Some((h, p)) => (h, parse_port(p)?),
        None => (authority, default_port),
    };
    let host = host_raw.to_ascii_lowercase();
    if host.is_empty()
        || host.len() > MAX_EMAIL_DOMAIN_LEN
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
        || !host.split('.').all(is_valid_dns_label)
    {
        return None;
    }
    Some((host, port))
}

fn parse_allowed_origin(raw: &str) -> Result<ParsedHttpOrigin, BillingError> {
    let invalid = || {
        BillingError::InvalidRequest(
            "configured public_site_origin is not a valid HTTP(S) origin".to_owned(),
        )
    };
    if raw.chars().any(char::is_control) {
        return Err(invalid());
    }
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() || trimmed.contains('\\') || trimmed.chars().any(char::is_whitespace) {
        return Err(invalid());
    }
    let (scheme_raw, authority) = trimmed.split_once("://").ok_or_else(invalid)?;
    if authority.contains(['/', '?', '#']) {
        return Err(invalid());
    }
    let (scheme, default_port) = parse_http_scheme(scheme_raw).ok_or_else(invalid)?;
    let (host, port) = parse_authority(authority, default_port).ok_or_else(invalid)?;
    Ok(ParsedHttpOrigin { scheme, host, port })
}

/// Validates a client-supplied billing redirect URL against the configured
/// `allowed_origin` (`public_site_origin`).
///
/// Rejects control characters, backslashes, embedded whitespace, userinfo (`@`),
/// non-HTTP(S) schemes, protocol-relative `//...` URLs, and any scheme, host,
/// or effective port mismatch. Accepts either absolute HTTP(S) URLs matching
/// `allowed_origin` with a `/`-prefixed path, or relative `/...` paths (which
/// are resolved against `allowed_origin`).
pub(crate) fn validate_public_redirect_url(
    raw: &str,
    allowed_origin: &str,
) -> Result<String, BillingError> {
    let expected = parse_allowed_origin(allowed_origin)?;
    let invalid = || {
        BillingError::InvalidRequest(
            "redirect URL must be a valid same-origin HTTP(S) URL matching the public site origin"
                .to_owned(),
        )
    };
    if raw.chars().any(char::is_control) {
        return Err(invalid());
    }
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_REDIRECT_URL_LEN
        || trimmed.contains('\\')
        || trimmed.chars().any(char::is_whitespace)
    {
        return Err(invalid());
    }
    if trimmed.starts_with('/') {
        if trimmed.starts_with("//") {
            return Err(invalid());
        }
        return Ok(format!("{}{trimmed}", expected.canonical()));
    }

    let (scheme_raw, rest) = trimmed.split_once("://").ok_or_else(invalid)?;
    let (scheme, default_port) = parse_http_scheme(scheme_raw).ok_or_else(invalid)?;
    let split_idx = rest.find(['/', '?', '#']).ok_or_else(invalid)?;
    let (authority, suffix) = rest.split_at(split_idx);
    if !suffix.starts_with('/') {
        return Err(invalid());
    }
    let (host, port) = parse_authority(authority, default_port).ok_or_else(invalid)?;
    let parsed = ParsedHttpOrigin { scheme, host, port };
    if parsed != expected {
        return Err(invalid());
    }
    Ok(format!("{}{suffix}", expected.canonical()))
}

#[cfg(test)]
mod tests;
