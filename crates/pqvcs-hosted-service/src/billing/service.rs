//! Core billing, automated Pilot issuance, Stripe webhook processing, and
//! customer license portal logic backed by ML-DSA-87 [`SignedApplianceLicense::sign`].

use std::collections::BTreeMap;
use std::sync::Arc;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use pqvcs_kernel::crypto::{KeyPair, SigAlgorithm};
use serde_json::Value;

use crate::license::{
    ApplianceLicensePayload, LicenseTier, SignedApplianceLicense, DEFAULT_GRACE_WINDOW_MS,
    DEFAULT_PILOT_VALIDITY_MS,
};

use super::email::{PortalEmailSender, UnconfiguredPortalEmailSender};
use super::portal_token::{compute_challenge_mac, sign_portal_token, verify_portal_token};
use super::store::BillingStore;
use super::stripe::{verify_stripe_webhook_signature, StripeCheckoutParams, StripeClient};
use super::{
    parse_tenant_id_hex, validate_email, BillingConfig, BillingError, CheckoutRequest,
    CheckoutSessionResult, IssuedLicenseRecord, PilotTrialRequest, PortalAuthRequest,
    PortalAuthResult, PortalChallengeRecord, PortalSessionResult, SubscriptionStatus,
    WebhookOutcome, PILOT_MAX_REPOS, PILOT_MAX_SEATS, PORTAL_CHALLENGE_ACCEPTED_MSG,
    TEAM_MAX_REPOS, TEAM_MAX_SEATS, TEAM_PRICE_PER_SEAT_MONTHLY_USD, TEAM_VALIDITY_MS,
};

/// Isolated billing and ML-DSA-87 license-signing service.
pub struct BillingService<S: StripeClient> {
    config: BillingConfig,
    issuer_key: KeyPair,
    stripe: S,
    email_sender: Arc<dyn PortalEmailSender>,
    store: BillingStore,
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
        let origin = self.config.public_site_origin.trim_end_matches('/');
        let success_url = req
            .success_url
            .unwrap_or_else(|| format!("{origin}/portal/?checkout=success&tenant={tenant_id_hex}"));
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

    /// Issues an automated 30-day ML-DSA-87 Pilot license for a verified work
    /// email with per-email and per-tenant rate limiting.
    pub fn issue_pilot_license(
        &self,
        req: PilotTrialRequest,
        now_ms: u64,
    ) -> Result<IssuedLicenseRecord, BillingError> {
        let email = validate_email(&req.work_email, true)?;
        let (tenant_id, tenant_id_hex) = parse_tenant_id_hex(&req.tenant_id_hex)?;
        if req.organization.trim().is_empty() {
            return Err(BillingError::InvalidRequest(
                "organization name is required for Pilot trial issuance".to_owned(),
            ));
        }
        let max_seats = req.max_seats.clamp(1, PILOT_MAX_SEATS);
        let max_repos = req.max_repos.clamp(1, PILOT_MAX_REPOS);
        self.store.check_pilot_rate_limit(
            &email,
            &tenant_id_hex,
            now_ms,
            self.config.pilot_rate_limit_ms,
        )?;
        let expires_at_ms = now_ms.saturating_add(DEFAULT_PILOT_VALIDITY_MS);
        let license_text = self.sign_license_text(
            tenant_id,
            LicenseTier::EnterprisePilot,
            max_seats,
            max_repos,
            now_ms,
            expires_at_ms,
        )?;
        let record = IssuedLicenseRecord {
            license_id: self.store.next_license_id("pilot"),
            tenant_id_hex,
            billing_email: email,
            tier: LicenseTier::EnterprisePilot.as_str().to_owned(),
            max_seats,
            max_repos,
            issued_at_ms: now_ms,
            expires_at_ms,
            source_event: "pilot-trial".to_owned(),
            license_text,
        };
        self.store.record_pilot_issuance(record.clone(), now_ms)?;
        Ok(record)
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

        if let Some(existing_license_id) = self.store.lookup_processed_event(&event_id) {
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

    /// Initiates a single-use out-of-band email verification challenge for `/portal/`.
    ///
    /// Always returns an identical generic `(message, expires_in_secs)` response whether
    /// or not the `(email, tenant_id_hex)` pair exists or email delivery fails, preventing
    /// tenant enumeration.
    pub fn request_portal_challenge(
        &self,
        raw_email: &str,
        raw_tenant_id_hex: &str,
        now_secs: u64,
    ) -> Result<(String, u64), BillingError> {
        let email = validate_email(raw_email, false)?;
        let (_, tenant_id_hex) = parse_tenant_id_hex(raw_tenant_id_hex)?;
        self.store.check_and_record_portal_challenge_request(
            &email,
            &tenant_id_hex,
            now_secs,
            self.config.portal_challenge_rate_limit_window_secs,
            self.config.portal_challenge_max_requests_per_window,
        )?;

        if let Some(customer) = self.store.find_customer_by_tenant(&tenant_id_hex)
            && customer.billing_email == email
        {
            let mut raw = [0u8; 16];
            if SystemRandom::new().fill(&mut raw).is_ok() {
                let verification_code = hex::encode(raw);
                let mac = compute_challenge_mac(
                    &self.config.portal_token_secret,
                    &tenant_id_hex,
                    &customer.billing_email,
                    &verification_code,
                );
                let record = PortalChallengeRecord {
                    tenant_id_hex: tenant_id_hex.clone(),
                    billing_email: customer.billing_email.clone(),
                    code_mac_hex: hex::encode(mac),
                    issued_at_secs: now_secs,
                    expires_at_secs: now_secs.saturating_add(self.config.portal_challenge_ttl_secs),
                    failed_attempts: 0,
                };
                if self
                    .store
                    .store_portal_challenge(
                        record,
                        now_secs,
                        self.config.portal_challenge_rate_limit_window_secs,
                    )
                    .is_ok()
                    && self
                        .email_sender
                        .send_portal_challenge(
                            &customer.billing_email,
                            &tenant_id_hex,
                            &verification_code,
                            self.config.portal_challenge_ttl_secs,
                        )
                        .is_err()
                {
                    // Never leak tenant existence on email delivery failure; revoke
                    // the undelivered challenge so it cannot be redeemed.
                    let _ = self.store.remove_portal_challenge(&tenant_id_hex);
                }
            }
        }

        Ok((
            PORTAL_CHALLENGE_ACCEPTED_MSG.to_owned(),
            self.config.portal_challenge_ttl_secs,
        ))
    }

    /// Verifies a single-use email challenge code in constant time, atomically
    /// consumes it, and issues a signed HMAC-SHA256 bearer session token for `/portal/`.
    pub fn authenticate_portal_owner(
        &self,
        req: PortalAuthRequest,
        now_secs: u64,
    ) -> Result<PortalAuthResult, BillingError> {
        let email = validate_email(&req.email, false)?;
        let (_, tenant_id_hex) = parse_tenant_id_hex(&req.tenant_id_hex)?;
        let normalized_code = req.challenge_code.trim().to_ascii_lowercase();
        if normalized_code.is_empty() {
            return Err(BillingError::InvalidRequest(
                "challenge_code is required".to_owned(),
            ));
        }
        let candidate_mac = compute_challenge_mac(
            &self.config.portal_token_secret,
            &tenant_id_hex,
            &email,
            &normalized_code,
        );
        self.store.verify_and_consume_portal_challenge(
            &tenant_id_hex,
            &email,
            &candidate_mac,
            now_secs,
            self.config.portal_challenge_rate_limit_window_secs,
            self.config.portal_auth_max_attempts_per_window,
            self.config.portal_challenge_max_attempts,
        )?;
        let expires_at_secs = now_secs.saturating_add(self.config.portal_token_ttl_secs);
        let access_token = sign_portal_token(
            &self.config.portal_token_secret,
            &email,
            &tenant_id_hex,
            expires_at_secs,
        );
        Ok(PortalAuthResult {
            access_token,
            expires_at_secs,
            tenant_id_hex,
            email,
        })
    }

    /// Creates a hosted Stripe Customer Portal session for an authenticated billing owner.
    pub fn create_portal_session(
        &self,
        bearer_token: &str,
        return_url: Option<&str>,
        now_secs: u64,
    ) -> Result<PortalSessionResult, BillingError> {
        let (_email, tenant_id_hex) =
            verify_portal_token(&self.config.portal_token_secret, bearer_token, now_secs)?;
        let customer = self
            .store
            .find_customer_by_tenant(&tenant_id_hex)
            .ok_or_else(|| BillingError::NotFound("billing customer not found".to_owned()))?;
        let stripe_customer_id = customer.stripe_customer_id.ok_or_else(|| {
            BillingError::InvalidRequest(
                "no Stripe billing customer linked to this tenant (Pilot trials upgrade via /pricing/)"
                    .to_owned(),
            )
        })?;
        let default_return = format!(
            "{}/portal/",
            self.config.public_site_origin.trim_end_matches('/')
        );
        let portal_url = self.stripe.create_billing_portal_session(
            &stripe_customer_id,
            return_url.unwrap_or(&default_return),
        )?;
        Ok(PortalSessionResult { portal_url })
    }

    /// Lists all signed `license.txt` artifacts belonging to the authenticated tenant.
    pub fn list_portal_licenses(
        &self,
        bearer_token: &str,
        now_secs: u64,
    ) -> Result<Vec<IssuedLicenseRecord>, BillingError> {
        let (_email, tenant_id_hex) =
            verify_portal_token(&self.config.portal_token_secret, bearer_token, now_secs)?;
        Ok(self.store.list_licenses_for_tenant(&tenant_id_hex))
    }

    /// Downloads a specific signed `license.txt` artifact for the authenticated tenant.
    pub fn download_portal_license(
        &self,
        bearer_token: &str,
        license_id: &str,
        now_secs: u64,
    ) -> Result<IssuedLicenseRecord, BillingError> {
        let (_email, tenant_id_hex) =
            verify_portal_token(&self.config.portal_token_secret, bearer_token, now_secs)?;
        self.store
            .get_license_for_tenant(&tenant_id_hex, license_id)
            .ok_or_else(|| BillingError::NotFound(format!("license `{license_id}` not found")))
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
        let record = IssuedLicenseRecord {
            license_id: self.store.next_license_id("team"),
            tenant_id_hex,
            billing_email,
            tier: LicenseTier::Team.as_str().to_owned(),
            max_seats,
            max_repos,
            issued_at_ms: now_ms,
            expires_at_ms,
            source_event: "checkout.session.completed".to_owned(),
            license_text,
        };
        self.store.record_stripe_issuance(
            event_id,
            record.clone(),
            stripe_customer_id,
            stripe_subscription_id,
            SubscriptionStatus::Active.as_str(),
        )?;
        Ok(WebhookOutcome::Issued(record))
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
        let existing = sub_id
            .and_then(|id| self.store.find_customer_by_subscription(id))
            .or_else(|| cust_id.and_then(|id| self.store.find_customer_by_stripe_id(id)))
            .or_else(|| {
                meta.get("tenant_id_hex")
                    .and_then(Value::as_str)
                    .and_then(|t| self.store.find_customer_by_tenant(t))
            });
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
            self.store.record_subscription_status(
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
        let record = IssuedLicenseRecord {
            license_id: self.store.next_license_id("team"),
            tenant_id_hex,
            billing_email,
            tier: LicenseTier::Team.as_str().to_owned(),
            max_seats: quantity,
            max_repos,
            issued_at_ms: now_ms,
            expires_at_ms: period_end_ms,
            source_event: "customer.subscription.updated".to_owned(),
            license_text,
        };
        self.store.record_stripe_issuance(
            event_id,
            record.clone(),
            cust_id.map(ToOwned::to_owned),
            sub_id.map(ToOwned::to_owned),
            status.as_str(),
        )?;
        Ok(WebhookOutcome::Issued(record))
    }

    fn process_subscription_deleted(
        &self,
        event_id: String,
        obj: &Value,
    ) -> Result<WebhookOutcome, BillingError> {
        let sub_id = obj.get("id").and_then(Value::as_str);
        let cust_id = obj.get("customer").and_then(Value::as_str);
        let meta = obj.get("metadata").unwrap_or(&Value::Null);
        let existing = sub_id
            .and_then(|id| self.store.find_customer_by_subscription(id))
            .or_else(|| cust_id.and_then(|id| self.store.find_customer_by_stripe_id(id)))
            .or_else(|| {
                meta.get("tenant_id_hex")
                    .and_then(Value::as_str)
                    .and_then(|t| self.store.find_customer_by_tenant(t))
            });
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
        self.store.record_subscription_status(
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
        let existing = sub_id
            .and_then(|id| self.store.find_customer_by_subscription(id))
            .or_else(|| cust_id.and_then(|id| self.store.find_customer_by_stripe_id(id)))
            .ok_or_else(|| {
                BillingError::NotFound(
                    "invoice.payment_failed references unknown customer/subscription".to_owned(),
                )
            })?;
        self.store.record_subscription_status(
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
        let existing = sub_id
            .and_then(|id| self.store.find_customer_by_subscription(id))
            .or_else(|| cust_id.and_then(|id| self.store.find_customer_by_stripe_id(id)))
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
        let record = IssuedLicenseRecord {
            license_id: self.store.next_license_id("renew"),
            tenant_id_hex,
            billing_email: existing.billing_email,
            tier: LicenseTier::Team.as_str().to_owned(),
            max_seats: existing.max_seats,
            max_repos: existing.max_repos,
            issued_at_ms: now_ms,
            expires_at_ms: period_end_ms,
            source_event: "invoice.paid".to_owned(),
            license_text,
        };
        self.store.record_stripe_issuance(
            event_id,
            record.clone(),
            cust_id.map(ToOwned::to_owned),
            sub_id.map(ToOwned::to_owned),
            SubscriptionStatus::Active.as_str(),
        )?;
        Ok(WebhookOutcome::Issued(record))
    }

    /// Returns the latest recorded Stripe subscription status for an authenticated portal token.
    pub fn portal_subscription_status(
        &self,
        bearer_token: &str,
        now_secs: u64,
    ) -> Result<Option<String>, BillingError> {
        let (_email, tenant_id_hex) =
            verify_portal_token(&self.config.portal_token_secret, bearer_token, now_secs)?;
        Ok(self
            .store
            .find_customer_by_tenant(&tenant_id_hex)
            .map(|c| c.subscription_status))
    }

    fn sign_license_text(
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
