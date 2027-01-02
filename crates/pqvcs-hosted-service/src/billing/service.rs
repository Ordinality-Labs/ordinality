//! Core billing, automated Pilot issuance, Stripe webhook processing, and
//! customer license portal logic backed by ML-DSA-87 [`SignedApplianceLicense::sign`].

use std::collections::BTreeMap;
use std::sync::Arc;

use pqvcs_kernel::crypto::{KeyPair, SigAlgorithm};
use serde_json::Value;

use crate::license::{
    ApplianceLicensePayload, LicenseTier, SignedApplianceLicense, DEFAULT_GRACE_WINDOW_MS,
};

use super::email::{PortalEmailSender, UnconfiguredPortalEmailSender};
use super::store::BillingStore;
use super::store_atomic::{AtomicStripeIssuanceParams, StripeIssuanceOutcome};
use super::stripe::{verify_stripe_webhook_signature, StripeCheckoutParams, StripeClient};
use super::{
    parse_tenant_id_hex, validate_email, BillingConfig, BillingError, CheckoutRequest,
    CheckoutSessionResult, SubscriptionStatus, WebhookOutcome, TEAM_MAX_REPOS, TEAM_MAX_SEATS,
    TEAM_PRICE_PER_SEAT_MONTHLY_USD, TEAM_VALIDITY_MS,
};

/// Isolated billing and ML-DSA-87 license-signing service.
pub struct BillingService<S: StripeClient> {
    pub(super) config: BillingConfig,
    issuer_key: KeyPair,
    pub(super) stripe: S,
    pub(super) email_sender: Arc<dyn PortalEmailSender>,
    pub(super) store: BillingStore,
}

impl<S: StripeClient> BillingService<S> {
    /// Creates a new [`BillingService`] backed by an ML-DSA-87 issuer [`KeyPair`].
    pub fn new(
        config: BillingConfig,
        issuer_key: KeyPair,
        stripe: S,
    ) -> Result<Self, BillingError> {
        Self::with_email_sender(
            config,
            issuer_key,
            stripe,
            Arc::new(UnconfiguredPortalEmailSender),
        )
    }

    /// Creates a new [`BillingService`] with a configured out-of-band [`PortalEmailSender`].
    pub fn with_email_sender(
        config: BillingConfig,
        issuer_key: KeyPair,
        stripe: S,
        email_sender: Arc<dyn PortalEmailSender>,
    ) -> Result<Self, BillingError> {
        if issuer_key.alg() != SigAlgorithm::MlDsa87 {
            return Err(BillingError::InvalidRequest(
                "license issuer key must be ML-DSA-87".to_owned(),
            ));
        }
        let store = BillingStore::open_with_compaction(
            config.state_file.clone(),
            config.gcs_store.clone(),
            config.journal_compact_entries,
            config.journal_compact_bytes,
        )?;
        Ok(Self {
            config,
            issuer_key,
            stripe,
            email_sender,
            store,
        })
    }

    /// Creates a Stripe Checkout session for a self-serve Team tier purchase
    /// ($49/seat/month billed annually, 1–50 seats, 1–50 repos).
    pub fn create_team_checkout(
        &self,
        req: CheckoutRequest,
    ) -> Result<CheckoutSessionResult, BillingError> {
        let email = validate_email(&req.email, false)?;
        let (_, tenant_id_hex) = parse_tenant_id_hex(&req.tenant_id_hex)?;
        if req.max_seats == 0 || req.max_seats > TEAM_MAX_SEATS {
            return Err(BillingError::InvalidRequest(format!(
                "Team tier max_seats must be between 1 and {TEAM_MAX_SEATS} (contact enterprise@ordinality.dev for 50+ seats)"
            )));
        }
        if req.max_repos == 0 || req.max_repos > TEAM_MAX_REPOS {
            return Err(BillingError::InvalidRequest(format!(
                "Team tier max_repos must be between 1 and {TEAM_MAX_REPOS}"
            )));
        }
        if let Some(existing) = self.store.find_customer_by_tenant(&tenant_id_hex)
            && !existing.billing_email.is_empty()
            && existing.billing_email != email
        {
            return Err(BillingError::Conflict(
                "tenant ID is already owned by a different billing email; transfer ownership through the customer portal or support"
                    .to_owned(),
            ));
        }
        let origin = self.config.public_site_origin.trim_end_matches('/');
        let success_url = req
            .success_url
            .unwrap_or_else(|| format!("{origin}/portal/?checkout=success"));
        let cancel_url = req
            .cancel_url
            .unwrap_or_else(|| format!("{origin}/pricing/?checkout=cancelled"));
        let params = StripeCheckoutParams {
            customer_email: email,
            price_id: self.config.stripe_team_price_id.clone(),
            quantity: req.max_seats,
            tenant_id_hex,
            max_repos: req.max_repos,
            success_url,
            cancel_url,
        };
        let (session_id, checkout_url) = self.stripe.create_checkout_session(&params)?;
        let annual_total_usd = req
            .max_seats
            .saturating_mul(TEAM_PRICE_PER_SEAT_MONTHLY_USD)
            .saturating_mul(12);
        Ok(CheckoutSessionResult {
            session_id,
            checkout_url,
            annual_total_usd,
        })
    }

    /// Verifies a Stripe webhook signature and idempotently processes
    /// `checkout.session.completed`, `customer.subscription.updated`, and
    /// `invoice.paid` events by minting ML-DSA-87 `license.txt` artifacts.
    pub fn handle_stripe_webhook(
        &self,
        signature_header: &str,
        raw_body: &[u8],
        now_ms: u64,
    ) -> Result<WebhookOutcome, BillingError> {
        let now_secs = now_ms / 1000;
        verify_stripe_webhook_signature(
            &self.config.stripe_webhook_secret,
            signature_header,
            raw_body,
            now_secs,
            self.config.webhook_tolerance_secs,
        )?;
        let event: Value = serde_json::from_slice(raw_body).map_err(|err| {
            BillingError::InvalidRequest(format!("invalid Stripe event JSON: {err}"))
        })?;
        let event_id = event
            .get("id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| BillingError::InvalidRequest("Stripe event missing `id`".to_owned()))?
            .to_owned();
        let event_type = event.get("type").and_then(Value::as_str).ok_or_else(|| {
            BillingError::InvalidRequest("Stripe event missing `type`".to_owned())
        })?;

        self.store.refresh_if_remote();
        if let Some(existing_license_id) = self.store.lookup_processed_event_cached(&event_id) {
            return Ok(WebhookOutcome::Duplicate {
                event_id,
                license_id: existing_license_id,
            });
        }

        let obj = event
            .get("data")
            .and_then(|d| d.get("object"))
            .ok_or_else(|| {
                BillingError::InvalidRequest("Stripe event missing `data.object`".to_owned())
            })?;

        match event_type {
            "checkout.session.completed" => self.process_checkout_completed(event_id, obj, now_ms),
            "customer.subscription.updated" => {
                self.process_subscription_updated(event_id, obj, now_ms)
            }
            "customer.subscription.deleted" => self.process_subscription_deleted(event_id, obj),
            "invoice.paid" => self.process_invoice_paid(event_id, obj, now_ms),
            "invoice.payment_failed" => self.process_invoice_payment_failed(event_id, obj),
            other => Ok(WebhookOutcome::Ignored {
                event_type: other.to_owned(),
            }),
        }
    }

    fn process_checkout_completed(
        &self,
        event_id: String,
        obj: &Value,
        now_ms: u64,
    ) -> Result<WebhookOutcome, BillingError> {
        let meta = obj.get("metadata").unwrap_or(&Value::Null);
        let tenant_raw = meta
            .get("tenant_id_hex")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                BillingError::InvalidRequest(
                    "checkout session missing metadata.tenant_id_hex".to_owned(),
                )
            })?;
        let (tenant_id, tenant_id_hex) = parse_tenant_id_hex(tenant_raw)?;
        let email_raw = obj
            .get("customer_email")
            .or_else(|| obj.get("customer_details").and_then(|d| d.get("email")))
            .and_then(Value::as_str)
            .unwrap_or("billing@example.com");
        let billing_email = validate_email(email_raw, false)?;
        let max_seats = parse_u64_meta(meta, "max_seats")
            .unwrap_or(1)
            .clamp(1, TEAM_MAX_SEATS);
        let max_repos = parse_u64_meta(meta, "max_repos")
            .unwrap_or(TEAM_MAX_REPOS)
            .clamp(1, TEAM_MAX_REPOS);
        let stripe_customer_id = obj
            .get("customer")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        let stripe_subscription_id = obj
            .get("subscription")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        let expires_at_ms = now_ms.saturating_add(TEAM_VALIDITY_MS);
        let license_text = self.sign_license_text(
            tenant_id,
            LicenseTier::Team,
            max_seats,
            max_repos,
            now_ms,
            expires_at_ms,
        )?;
        match self
            .store
            .record_stripe_issuance_atomic(AtomicStripeIssuanceParams {
                event_id: event_id.clone(),
                license_prefix: "team",
                tenant_id_hex,
                billing_email,
                tier: LicenseTier::Team.as_str().to_owned(),
                max_seats,
                max_repos,
                issued_at_ms: now_ms,
                expires_at_ms,
                source_event: "checkout.session.completed".to_owned(),
                license_text,
                stripe_customer_id,
                stripe_subscription_id,
                subscription_status: SubscriptionStatus::Active.as_str().to_owned(),
            })? {
            StripeIssuanceOutcome::Issued(record) => Ok(WebhookOutcome::Issued(record)),
            StripeIssuanceOutcome::Duplicate(license_id) => Ok(WebhookOutcome::Duplicate {
                event_id,
                license_id,
            }),
        }
    }

    fn process_subscription_updated(
        &self,
        event_id: String,
        obj: &Value,
        now_ms: u64,
    ) -> Result<WebhookOutcome, BillingError> {
        let status_raw = obj.get("status").and_then(Value::as_str).ok_or_else(|| {
            BillingError::InvalidRequest("subscription update missing `status`".to_owned())
        })?;
        let status = SubscriptionStatus::parse(status_raw).ok_or_else(|| {
            BillingError::InvalidRequest(format!(
                "unrecognized Stripe subscription status `{status_raw}`"
            ))
        })?;

        let sub_id = obj.get("id").and_then(Value::as_str);
        let cust_id = obj.get("customer").and_then(Value::as_str);
        let meta = obj.get("metadata").unwrap_or(&Value::Null);
        let existing = self.store.find_customer_cached(
            sub_id,
            cust_id,
            meta.get("tenant_id_hex").and_then(Value::as_str),
        );
        let tenant_raw = meta
            .get("tenant_id_hex")
            .and_then(Value::as_str)
            .or_else(|| existing.as_ref().map(|c| c.tenant_id_hex.as_str()))
            .ok_or_else(|| {
                BillingError::InvalidRequest(
                    "subscription update cannot be mapped to a tenant_id_hex".to_owned(),
                )
            })?;
        let (tenant_id, tenant_id_hex) = parse_tenant_id_hex(tenant_raw)?;

        if !status.is_entitled() {
            self.store.record_subscription_status_cached(
                event_id,
                &tenant_id_hex,
                cust_id.map(ToOwned::to_owned),
                sub_id.map(ToOwned::to_owned),
                status.as_str(),
            )?;
            return Ok(WebhookOutcome::StatusUpdated {
                event_type: "customer.subscription.updated".to_owned(),
                tenant_id_hex,
                subscription_status: status.as_str().to_owned(),
            });
        }

        let period_end_ms = obj
            .get("current_period_end")
            .and_then(Value::as_u64)
            .map(|secs| secs.saturating_mul(1000))
            .filter(|&ms| ms > now_ms)
            .ok_or_else(|| {
                BillingError::InvalidRequest(
                    "subscription update missing future `current_period_end`".to_owned(),
                )
            })?;

        let quantity = obj
            .get("items")
            .and_then(|items| items.get("data"))
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
            .and_then(|first| first.get("quantity"))
            .and_then(Value::as_u64)
            .or_else(|| parse_u64_meta(meta, "max_seats"))
            .or_else(|| existing.as_ref().map(|c| c.max_seats))
            .unwrap_or(1)
            .clamp(1, TEAM_MAX_SEATS);
        let max_repos = parse_u64_meta(meta, "max_repos")
            .or_else(|| existing.as_ref().map(|c| c.max_repos))
            .unwrap_or(TEAM_MAX_REPOS)
            .clamp(1, TEAM_MAX_REPOS);
        let billing_email = existing
            .as_ref()
            .map(|c| c.billing_email.clone())
            .unwrap_or_default();
        let license_text = self.sign_license_text(
            tenant_id,
            LicenseTier::Team,
            quantity,
            max_repos,
            now_ms,
            period_end_ms,
        )?;
        match self
            .store
            .record_stripe_issuance_atomic(AtomicStripeIssuanceParams {
                event_id: event_id.clone(),
                license_prefix: "team",
                tenant_id_hex,
                billing_email,
                tier: LicenseTier::Team.as_str().to_owned(),
                max_seats: quantity,
                max_repos,
                issued_at_ms: now_ms,
                expires_at_ms: period_end_ms,
                source_event: "customer.subscription.updated".to_owned(),
                license_text,
                stripe_customer_id: cust_id.map(ToOwned::to_owned),
                stripe_subscription_id: sub_id.map(ToOwned::to_owned),
                subscription_status: status.as_str().to_owned(),
            })? {
            StripeIssuanceOutcome::Issued(record) => Ok(WebhookOutcome::Issued(record)),
            StripeIssuanceOutcome::Duplicate(license_id) => Ok(WebhookOutcome::Duplicate {
                event_id,
                license_id,
            }),
        }
    }

    fn process_subscription_deleted(
        &self,
        event_id: String,
        obj: &Value,
    ) -> Result<WebhookOutcome, BillingError> {
        let sub_id = obj.get("id").and_then(Value::as_str);
        let cust_id = obj.get("customer").and_then(Value::as_str);
        let meta = obj.get("metadata").unwrap_or(&Value::Null);
        let existing = self.store.find_customer_cached(
            sub_id,
            cust_id,
            meta.get("tenant_id_hex").and_then(Value::as_str),
        );
        let tenant_raw = meta
            .get("tenant_id_hex")
            .and_then(Value::as_str)
            .or_else(|| existing.as_ref().map(|c| c.tenant_id_hex.as_str()))
            .ok_or_else(|| {
                BillingError::NotFound(
                    "customer.subscription.deleted references unknown customer/subscription"
                        .to_owned(),
                )
            })?;
        let (_, tenant_id_hex) = parse_tenant_id_hex(tenant_raw)?;
        self.store.record_subscription_status_cached(
            event_id,
            &tenant_id_hex,
            cust_id.map(ToOwned::to_owned),
            sub_id.map(ToOwned::to_owned),
            SubscriptionStatus::Canceled.as_str(),
        )?;
        Ok(WebhookOutcome::StatusUpdated {
            event_type: "customer.subscription.deleted".to_owned(),
            tenant_id_hex,
            subscription_status: SubscriptionStatus::Canceled.as_str().to_owned(),
        })
    }

    fn process_invoice_payment_failed(
        &self,
        event_id: String,
        obj: &Value,
    ) -> Result<WebhookOutcome, BillingError> {
        let sub_id = obj.get("subscription").and_then(Value::as_str);
        let cust_id = obj.get("customer").and_then(Value::as_str);
        let existing = self
            .store
            .find_customer_cached(sub_id, cust_id, None)
            .ok_or_else(|| {
                BillingError::NotFound(
                    "invoice.payment_failed references unknown customer/subscription".to_owned(),
                )
            })?;
        self.store.record_subscription_status_cached(
            event_id,
            &existing.tenant_id_hex,
            cust_id.map(ToOwned::to_owned),
            sub_id.map(ToOwned::to_owned),
            SubscriptionStatus::PastDue.as_str(),
        )?;
        Ok(WebhookOutcome::StatusUpdated {
            event_type: "invoice.payment_failed".to_owned(),
            tenant_id_hex: existing.tenant_id_hex,
            subscription_status: SubscriptionStatus::PastDue.as_str().to_owned(),
        })
    }

    fn process_invoice_paid(
        &self,
        event_id: String,
        obj: &Value,
        now_ms: u64,
    ) -> Result<WebhookOutcome, BillingError> {
        let sub_id = obj.get("subscription").and_then(Value::as_str);
        let cust_id = obj.get("customer").and_then(Value::as_str);
        let existing = self
            .store
            .find_customer_cached(sub_id, cust_id, None)
            .ok_or_else(|| {
                BillingError::NotFound(
                    "invoice.paid references unknown customer/subscription".to_owned(),
                )
            })?;
        let (tenant_id, tenant_id_hex) = parse_tenant_id_hex(&existing.tenant_id_hex)?;
        let period_end_ms = obj
            .get("lines")
            .and_then(|l| l.get("data"))
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
            .and_then(|line| line.get("period"))
            .and_then(|p| p.get("end"))
            .and_then(Value::as_u64)
            .map(|secs| secs.saturating_mul(1000))
            .filter(|&ms| ms > now_ms)
            .unwrap_or_else(|| now_ms.saturating_add(TEAM_VALIDITY_MS));
        let license_text = self.sign_license_text(
            tenant_id,
            LicenseTier::Team,
            existing.max_seats,
            existing.max_repos,
            now_ms,
            period_end_ms,
        )?;
        match self
            .store
            .record_stripe_issuance_atomic(AtomicStripeIssuanceParams {
                event_id: event_id.clone(),
                license_prefix: "renew",
                tenant_id_hex,
                billing_email: existing.billing_email,
                tier: LicenseTier::Team.as_str().to_owned(),
                max_seats: existing.max_seats,
                max_repos: existing.max_repos,
                issued_at_ms: now_ms,
                expires_at_ms: period_end_ms,
                source_event: "invoice.paid".to_owned(),
                license_text,
                stripe_customer_id: cust_id.map(ToOwned::to_owned),
                stripe_subscription_id: sub_id.map(ToOwned::to_owned),
                subscription_status: SubscriptionStatus::Active.as_str().to_owned(),
            })? {
            StripeIssuanceOutcome::Issued(record) => Ok(WebhookOutcome::Issued(record)),
            StripeIssuanceOutcome::Duplicate(license_id) => Ok(WebhookOutcome::Duplicate {
                event_id,
                license_id,
            }),
        }
    }

    /// Returns the latest recorded Stripe subscription status for an authenticated portal token.
    pub fn portal_subscription_status(
        &self,
        bearer_token: &str,
        now_secs: u64,
    ) -> Result<Option<String>, BillingError> {
        let customer = self.authorize_portal_token(bearer_token, now_secs)?;
        Ok(Some(customer.subscription_status))
    }

    pub(super) fn sign_license_text(
        &self,
        tenant_id: [u8; 16],
        tier: LicenseTier,
        max_seats: u64,
        max_repos: u64,
        issued_at_ms: u64,
        expires_at_ms: u64,
    ) -> Result<String, BillingError> {
        let payload = ApplianceLicensePayload {
            tenant_id,
            tier,
            max_seats,
            max_repos,
            issued_at_ms,
            expires_at_ms,
            grace_window_ms: DEFAULT_GRACE_WINDOW_MS,
            entitlements: tier.default_entitlements(),
            extra_quotas: BTreeMap::new(),
        };
        let signed = SignedApplianceLicense::sign(payload, &self.issuer_key)
            .map_err(|err| BillingError::Upstream(format!("ML-DSA-87 sign failed: {err}")))?;
        signed
            .encode_text()
            .map_err(|err| BillingError::Upstream(format!("encode license.txt failed: {err}")))
    }
}

fn parse_u64_meta(meta: &Value, key: &str) -> Option<u64> {
    let val = meta.get(key)?;
    val.as_u64()
        .or_else(|| val.as_str().and_then(|s| s.trim().parse::<u64>().ok()))
}
