//! Pilot work-email verification, customer portal two-step authentication,
//! session revocation, and license download authorization for [`BillingService`].

use aws_lc_rs::rand::{SecureRandom, SystemRandom};

use crate::license::{LicenseTier, DEFAULT_PILOT_VALIDITY_MS};

use super::portal_token::{
    compute_challenge_mac, compute_pilot_challenge_mac, sign_portal_token, verify_portal_token,
};
use super::service::BillingService;
use super::store_atomic::AtomicPilotIssuanceParams;
use super::stripe::StripeClient;
use super::{
    parse_tenant_id_hex, validate_email, validate_public_redirect_url, BillingError,
    CustomerSubscriptionRecord, IssuedLicenseRecord, PilotTrialRequest, PortalAuthRequest,
    PortalAuthResult, PortalChallengeRecord, PortalSessionResult, PILOT_CHALLENGE_ACCEPTED_MSG,
    PILOT_MAX_REPOS, PILOT_MAX_SEATS, PORTAL_AUTH_FAILED_MSG, PORTAL_CHALLENGE_ACCEPTED_MSG,
};

impl<S: StripeClient> BillingService<S> {
    /// Initiates out-of-band work-email verification for an automated 30-day Pilot license.
    pub fn request_pilot_challenge(
        &self,
        work_email: &str,
        tenant_id_hex: &str,
        organization: &str,
        now_secs: u64,
    ) -> Result<(String, u64), BillingError> {
        self.request_pilot_challenge_from_ip(
            work_email,
            tenant_id_hex,
            organization,
            None,
            now_secs,
        )
    }

    /// Initiates out-of-band work-email verification for an automated 30-day Pilot license
    /// with optional per-IP rate limiting.
    pub fn request_pilot_challenge_from_ip(
        &self,
        work_email: &str,
        tenant_id_hex: &str,
        organization: &str,
        client_ip: Option<&str>,
        now_secs: u64,
    ) -> Result<(String, u64), BillingError> {
        let email = validate_email(work_email, true)?;
        let (_, tenant_id_hex) = parse_tenant_id_hex(tenant_id_hex)?;
        if organization.trim().is_empty() {
            return Err(BillingError::InvalidRequest(
                "organization name is required for Pilot trial issuance".to_owned(),
            ));
        }
        self.store.check_and_record_portal_challenge_request(
            &email,
            &tenant_id_hex,
            client_ip,
            now_secs,
            self.config.portal_challenge_rate_limit_window_secs,
            self.config.portal_challenge_max_requests_per_window,
            self.config.portal_challenge_max_requests_per_ip_window,
        )?;
        self.store.check_pilot_rate_limit(
            &email,
            &tenant_id_hex,
            now_secs.saturating_mul(1000),
            self.config.pilot_rate_limit_ms,
        )?;

        let mut raw = [0u8; 16];
        SystemRandom::new().fill(&mut raw).map_err(|_| {
            BillingError::Upstream("CSPRNG failure generating Pilot code".to_owned())
        })?;
        let verification_code = hex::encode(raw);
        let mac = compute_pilot_challenge_mac(
            &self.config.portal_token_secret,
            &tenant_id_hex,
            &email,
            &verification_code,
        );
        let record = PortalChallengeRecord {
            tenant_id_hex: tenant_id_hex.clone(),
            billing_email: email.clone(),
            code_mac_hex: hex::encode(mac),
            issued_at_secs: now_secs,
            expires_at_secs: now_secs.saturating_add(self.config.portal_challenge_ttl_secs),
            failed_attempts: 0,
        };
        self.store.store_pilot_challenge(
            record,
            now_secs,
            self.config.portal_challenge_rate_limit_window_secs,
        )?;
        if let Err(err) = self.email_sender.send_pilot_challenge(
            &email,
            &tenant_id_hex,
            &verification_code,
            self.config.portal_challenge_ttl_secs,
        ) {
            let _ = self.store.remove_pilot_challenge(&tenant_id_hex);
            return Err(err);
        }
        Ok((
            PILOT_CHALLENGE_ACCEPTED_MSG.to_owned(),
            self.config.portal_challenge_ttl_secs,
        ))
    }

    /// Issues an automated 30-day ML-DSA-87 Pilot license after verifying
    /// work-email ownership via single-use challenge code.
    pub fn issue_pilot_license(
        &self,
        req: PilotTrialRequest,
        now_ms: u64,
    ) -> Result<IssuedLicenseRecord, BillingError> {
        self.issue_pilot_license_from_ip(req, None, now_ms)
    }

    /// Issues an automated 30-day ML-DSA-87 Pilot license with optional per-IP
    /// attempt rate limiting.
    pub fn issue_pilot_license_from_ip(
        &self,
        req: PilotTrialRequest,
        client_ip: Option<&str>,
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
        let normalized_code = req.challenge_code.trim().to_ascii_lowercase();
        let candidate_mac = (!normalized_code.is_empty()).then(|| {
            compute_pilot_challenge_mac(
                &self.config.portal_token_secret,
                &tenant_id_hex,
                &email,
                &normalized_code,
            )
        });
        let expires_at_ms = now_ms.saturating_add(DEFAULT_PILOT_VALIDITY_MS);
        let params = AtomicPilotIssuanceParams {
            email: &email,
            tenant_id_hex: &tenant_id_hex,
            candidate_mac: candidate_mac.as_deref(),
            client_ip,
            now_ms,
            pilot_rate_limit_ms: self.config.pilot_rate_limit_ms,
            window_secs: self.config.portal_challenge_rate_limit_window_secs,
            max_attempts_per_window: self.config.portal_auth_max_attempts_per_window,
            max_attempts_per_ip_window: self.config.portal_auth_max_attempts_per_ip_window,
            max_failed_per_challenge: self.config.portal_challenge_max_attempts,
            tier: LicenseTier::EnterprisePilot.as_str(),
            max_seats,
            max_repos,
            expires_at_ms,
        };
        self.store.issue_pilot_license_atomic(params, || {
            self.sign_license_text(
                tenant_id,
                LicenseTier::EnterprisePilot,
                max_seats,
                max_repos,
                now_ms,
                expires_at_ms,
            )
        })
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
        self.request_portal_challenge_from_ip(raw_email, raw_tenant_id_hex, None, now_secs)
    }

    /// Initiates a single-use out-of-band email verification challenge for `/portal/`
    /// with optional per-IP rate limiting.
    pub fn request_portal_challenge_from_ip(
        &self,
        raw_email: &str,
        raw_tenant_id_hex: &str,
        client_ip: Option<&str>,
        now_secs: u64,
    ) -> Result<(String, u64), BillingError> {
        let email = validate_email(raw_email, false)?;
        let (_, tenant_id_hex) = parse_tenant_id_hex(raw_tenant_id_hex)?;
        self.store.check_and_record_portal_challenge_request(
            &email,
            &tenant_id_hex,
            client_ip,
            now_secs,
            self.config.portal_challenge_rate_limit_window_secs,
            self.config.portal_challenge_max_requests_per_window,
            self.config.portal_challenge_max_requests_per_ip_window,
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
        self.authenticate_portal_owner_from_ip(req, None, now_secs)
    }

    /// Verifies a single-use email challenge code with optional per-IP attempt rate limiting.
    pub fn authenticate_portal_owner_from_ip(
        &self,
        req: PortalAuthRequest,
        client_ip: Option<&str>,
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
        let session_version = self.store.verify_and_consume_portal_challenge(
            &tenant_id_hex,
            &email,
            &candidate_mac,
            client_ip,
            now_secs,
            self.config.portal_challenge_rate_limit_window_secs,
            self.config.portal_auth_max_attempts_per_window,
            self.config.portal_auth_max_attempts_per_ip_window,
            self.config.portal_challenge_max_attempts,
        )?;
        let expires_at_secs = now_secs.saturating_add(self.config.portal_token_ttl_secs);
        let access_token = sign_portal_token(
            &self.config.portal_token_secret,
            &email,
            &tenant_id_hex,
            expires_at_secs,
            session_version,
        );
        Ok(PortalAuthResult {
            access_token,
            expires_at_secs,
            tenant_id_hex,
            email,
        })
    }

    /// Verifies a portal bearer token against its HMAC signature, expiry, current
    /// `customer.billing_email`, and server-side `session_version`.
    pub(super) fn authorize_portal_token(
        &self,
        bearer_token: &str,
        now_secs: u64,
    ) -> Result<CustomerSubscriptionRecord, BillingError> {
        let (email, tenant_id_hex, token_session_version) =
            verify_portal_token(&self.config.portal_token_secret, bearer_token, now_secs)?;
        let customer = self
            .store
            .find_customer_by_tenant(&tenant_id_hex)
            .ok_or_else(|| BillingError::Unauthorized(PORTAL_AUTH_FAILED_MSG.to_owned()))?;
        if customer.billing_email != email || customer.session_version != token_session_version {
            return Err(BillingError::Unauthorized(
                "portal session has been revoked or ownership changed".to_owned(),
            ));
        }
        Ok(customer)
    }

    /// Immediately revokes all active portal bearer tokens for the authenticated tenant
    /// by incrementing its server-side `session_version`.
    pub fn revoke_portal_session(
        &self,
        bearer_token: &str,
        now_secs: u64,
    ) -> Result<(), BillingError> {
        let (email, tenant_id_hex, token_session_version) =
            verify_portal_token(&self.config.portal_token_secret, bearer_token, now_secs)?;
        self.store
            .authorize_and_revoke_sessions(&email, &tenant_id_hex, token_session_version)?;
        Ok(())
    }

    /// Creates a hosted Stripe Customer Portal session for an authenticated billing owner.
    pub fn create_portal_session(
        &self,
        bearer_token: &str,
        return_url: Option<&str>,
        now_secs: u64,
    ) -> Result<PortalSessionResult, BillingError> {
        let customer = self.authorize_portal_token(bearer_token, now_secs)?;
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
        let validated_return_url = validate_public_redirect_url(
            return_url.unwrap_or(&default_return),
            &self.config.public_site_origin,
        )?;
        let portal_url = self
            .stripe
            .create_billing_portal_session(&stripe_customer_id, &validated_return_url)?;
        Ok(PortalSessionResult { portal_url })
    }

    /// Lists all signed `license.txt` artifacts belonging to the authenticated tenant.
    pub fn list_portal_licenses(
        &self,
        bearer_token: &str,
        now_secs: u64,
    ) -> Result<Vec<IssuedLicenseRecord>, BillingError> {
        let (email, tenant_id_hex, token_session_version) =
            verify_portal_token(&self.config.portal_token_secret, bearer_token, now_secs)?;
        self.store
            .authorize_and_list_licenses(&email, &tenant_id_hex, token_session_version)
    }

    /// Downloads a specific signed `license.txt` artifact for the authenticated tenant.
    pub fn download_portal_license(
        &self,
        bearer_token: &str,
        license_id: &str,
        now_secs: u64,
    ) -> Result<IssuedLicenseRecord, BillingError> {
        let (email, tenant_id_hex, token_session_version) =
            verify_portal_token(&self.config.portal_token_secret, bearer_token, now_secs)?;
        self.store.authorize_and_get_license(
            &email,
            &tenant_id_hex,
            token_session_version,
            license_id,
        )
    }
}
