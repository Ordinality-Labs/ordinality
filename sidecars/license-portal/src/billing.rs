//! Payment processor integration for self-serve Team subscriptions and
//! seat-expansion renewals ($49/seat/month, billed annually).
//!
//! Verifies Stripe-compatible HMAC-SHA256 webhook signatures using `aws-lc-rs`
//! constant-time comparison before marking a checkout session paid and
//! unlocking ML-DSA-87 license issuance.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use aws_lc_rs::{constant_time, hmac};

use crate::signing_enclave::{parse_tenant_id_hex, TEAM_MAX_REPOS, TEAM_MAX_SEATS};

/// Published Team tier list price per seat per month in USD cents ($49.00).
pub const TEAM_PRICE_CENTS_PER_SEAT_MONTH: u64 = 4_900;
/// Annual billing cycle length in months.
pub const ANNUAL_BILLING_MONTHS: u64 = 12;

/// Lifecycle state of a self-serve Team checkout session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckoutStatus {
    /// Awaiting payment confirmation from the payment processor webhook.
    PendingPayment,
    /// Payment verified via signed webhook; eligible for license issuance.
    Paid,
    /// Signed `license.txt` has been issued for this session.
    Issued,
}

impl CheckoutStatus {
    /// Lowercase JSON status label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PendingPayment => "pending_payment",
            Self::Paid => "paid",
            Self::Issued => "issued",
        }
    }
}

/// Recorded Team checkout or seat-expansion renewal session.
#[derive(Debug, Clone)]
pub struct CheckoutSession {
    /// Unique checkout session identifier (e.g. `cs_ord_...`).
    pub session_id: String,
    /// Customer's 32-char lowercase hex `tenant_id`.
    pub tenant_id_hex: String,
    /// Customer billing email.
    pub customer_email: String,
    /// Purchased seat count (`1..=50`).
    pub max_seats: u64,
    /// Purchased repository limit (`1..=50`).
    pub max_repos: u64,
    /// Whether this session is a seat-expansion renewal of an existing Team license.
    pub is_renewal: bool,
    /// Total annual amount in USD cents (`max_seats * 4900 * 12`).
    pub amount_cents_usd: u64,
    /// Current session status.
    pub status: CheckoutStatus,
    /// Hosted checkout URL returned to the browser.
    pub checkout_url: String,
    /// Optional extensible quotas attached to the order.
    pub extra_quotas: BTreeMap<String, u64>,
}

/// Payment processor boundary for creating checkout sessions and verifying
/// signed payment webhooks.
pub trait PaymentProcessor: Send + Sync {
    /// Creates a new Team checkout or seat-expansion renewal session.
    fn create_team_checkout(
        &self,
        tenant_id_hex: &str,
        customer_email: &str,
        max_seats: u64,
        max_repos: u64,
        is_renewal: bool,
        extra_quotas: BTreeMap<String, u64>,
    ) -> Result<CheckoutSession, String>;

    /// Verifies a payment webhook signature (`t=<unix_ts>,v1=<hmac_sha256_hex>`).
    fn verify_webhook_signature(&self, signature_header: &str, raw_body: &[u8]) -> bool;

    /// Marks `session_id` as paid after webhook verification.
    fn mark_paid(&self, session_id: &str) -> Result<CheckoutSession, String>;

    /// Looks up an existing checkout session.
    fn get_session(&self, session_id: &str) -> Option<CheckoutSession>;

    /// Marks a paid session as issued once the enclave has signed `license.txt`.
    fn mark_issued(&self, session_id: &str) -> Result<CheckoutSession, String>;
}

/// Stripe-compatible HMAC-SHA256 payment processor adapter with in-memory
/// session state for self-serve checkout and deterministic testing.
pub struct StripeCompatibleProcessor {
    webhook_secret: Vec<u8>,
    checkout_base_url: String,
    next_id: AtomicU64,
    sessions: Mutex<BTreeMap<String, CheckoutSession>>,
}

impl StripeCompatibleProcessor {
    /// Creates a new processor with `webhook_secret` used to verify
    /// `Stripe-Signature` headers.
    pub fn new(webhook_secret: impl Into<Vec<u8>>, checkout_base_url: impl Into<String>) -> Self {
        Self {
            webhook_secret: webhook_secret.into(),
            checkout_base_url: checkout_base_url.into(),
            next_id: AtomicU64::new(1),
            sessions: Mutex::new(BTreeMap::new()),
        }
    }

    /// Computes a Stripe-compatible `t=<timestamp>,v1=<hex>` webhook signature
    /// header for `raw_body` (used by tests and webhook relays).
    pub fn sign_webhook_payload(&self, timestamp_secs: u64, raw_body: &[u8]) -> String {
        let key = hmac::Key::new(hmac::HMAC_SHA256, &self.webhook_secret);
        let mut msg = format!("{timestamp_secs}.").into_bytes();
        msg.extend_from_slice(raw_body);
        let tag = hmac::sign(&key, &msg);
        format!("t={timestamp_secs},v1={}", hex::encode(tag.as_ref()))
    }
}

impl PaymentProcessor for StripeCompatibleProcessor {
    fn create_team_checkout(
        &self,
        tenant_id_hex: &str,
        customer_email: &str,
        max_seats: u64,
        max_repos: u64,
        is_renewal: bool,
        extra_quotas: BTreeMap<String, u64>,
    ) -> Result<CheckoutSession, String> {
        let _ = parse_tenant_id_hex(tenant_id_hex).map_err(|e| e.to_string())?;
        let email = customer_email.trim();
        if email.is_empty() || !email.contains('@') {
            return Err("ERR_PORTAL_INVALID_REQUEST: valid customer_email is required".to_owned());
        }
        if max_seats == 0 || max_seats > TEAM_MAX_SEATS {
            return Err(format!(
                "ERR_PORTAL_INVALID_REQUEST: Team max_seats must be between 1 and {TEAM_MAX_SEATS}"
            ));
        }
        if max_repos == 0 || max_repos > TEAM_MAX_REPOS {
            return Err(format!(
                "ERR_PORTAL_INVALID_REQUEST: Team max_repos must be between 1 and {TEAM_MAX_REPOS}"
            ));
        }
        let seq = self.next_id.fetch_add(1, Ordering::SeqCst);
        let session_id = format!("cs_ord_{seq:08x}");
        let amount_cents_usd = max_seats
            .saturating_mul(TEAM_PRICE_CENTS_PER_SEAT_MONTH)
            .saturating_mul(ANNUAL_BILLING_MONTHS);
        let checkout_url = format!("{}/checkout/{session_id}", self.checkout_base_url);
        let session = CheckoutSession {
            session_id: session_id.clone(),
            tenant_id_hex: tenant_id_hex.trim().to_owned(),
            customer_email: email.to_owned(),
            max_seats,
            max_repos,
            is_renewal,
            amount_cents_usd,
            status: CheckoutStatus::PendingPayment,
            checkout_url,
            extra_quotas,
        };
        let mut guard = self
            .sessions
            .lock()
            .map_err(|_| "ERR_PORTAL_INTERNAL: session lock poisoned".to_owned())?;
        guard.insert(session_id, session.clone());
        Ok(session)
    }

    fn verify_webhook_signature(&self, signature_header: &str, raw_body: &[u8]) -> bool {
        let mut timestamp: Option<&str> = None;
        let mut v1_sig: Option<&str> = None;
        for part in signature_header.split(',') {
            let Some((k, v)) = part.trim().split_once('=') else {
                continue;
            };
            match k.trim() {
                "t" => timestamp = Some(v.trim()),
                "v1" => v1_sig = Some(v.trim()),
                _ => {}
            }
        }
        let (Some(ts), Some(presented_hex)) = (timestamp, v1_sig) else {
            return false;
        };
        if ts.is_empty() || !ts.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        let Ok(presented_bytes) = hex::decode(presented_hex) else {
            return false;
        };
        let key = hmac::Key::new(hmac::HMAC_SHA256, &self.webhook_secret);
        let mut msg = format!("{ts}.").into_bytes();
        msg.extend_from_slice(raw_body);
        let expected = hmac::sign(&key, &msg);
        constant_time::verify_slices_are_equal(expected.as_ref(), &presented_bytes).is_ok()
    }

    fn mark_paid(&self, session_id: &str) -> Result<CheckoutSession, String> {
        let mut guard = self
            .sessions
            .lock()
            .map_err(|_| "ERR_PORTAL_INTERNAL: session lock poisoned".to_owned())?;
        let Some(session) = guard.get_mut(session_id) else {
            return Err("ERR_PORTAL_NOT_FOUND: unknown checkout session".to_owned());
        };
        if session.status == CheckoutStatus::PendingPayment {
            session.status = CheckoutStatus::Paid;
        }
        Ok(session.clone())
    }

    fn get_session(&self, session_id: &str) -> Option<CheckoutSession> {
        self.sessions
            .lock()
            .ok()
            .and_then(|guard| guard.get(session_id).cloned())
    }

    fn mark_issued(&self, session_id: &str) -> Result<CheckoutSession, String> {
        let mut guard = self
            .sessions
            .lock()
            .map_err(|_| "ERR_PORTAL_INTERNAL: session lock poisoned".to_owned())?;
        let Some(session) = guard.get_mut(session_id) else {
            return Err("ERR_PORTAL_NOT_FOUND: unknown checkout session".to_owned());
        };
        if session.status == CheckoutStatus::PendingPayment {
            return Err("ERR_PORTAL_PAYMENT_REQUIRED: checkout session is not paid".to_owned());
        }
        session.status = CheckoutStatus::Issued;
        Ok(session.clone())
    }
}
