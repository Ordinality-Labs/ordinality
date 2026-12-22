//! External G1 terms and admission (M7-1.3).
//!
//! External admission is a separately signed control decision. It is not a
//! proof trust root and it is not inferred from a successful engineering run.
//! This module owns the canonical, bounded facts that an adapter supplies after
//! authenticating the three required signers and the tenant.

use std::collections::BTreeSet;
use std::fmt;

use aws_lc_rs::digest;

use pqvcs_server_foundation::rec_codec::{
    check_record_size, put_b, put_n, put_u64, Reader, RecordError, RecordErrorKind,
};
use pqvcs_server_foundation::time::TimeIntervalMs;
use pqvcs_wire::hosted_enrollment::{EvidenceClass, HostedScope};

/// Canonical external terms record tag.
pub const EXTERNAL_TERMS_TAG: &[u8] = b"pqvcs/hosted-terms/v1\0";
/// Schema identifier for external terms.
pub const EXTERNAL_TERMS_SCHEMA_VERSION: &str = "pqvcs-hosted-terms/v1";
/// Schema identifier for external approval packets.
pub const EXTERNAL_APPROVAL_SCHEMA_VERSION: &str = "pqvcs-hosted-approval/v1";
/// Canonical external approval record tag.
pub const EXTERNAL_APPROVAL_TAG: &[u8] = b"pqvcs/hosted-approval/v1\0";
/// Maximum bytes in a terms text field.
pub const MAX_TERMS_FIELD_BYTES: usize = 8_192;
/// Maximum entries in one terms list.
pub const MAX_TERMS_LIST_ITEMS: usize = 64;
/// Maximum bytes in a signer identity.
pub const MAX_SIGNER_ID_BYTES: usize = 256;
/// Maximum bytes in a detached signature fact.
pub const MAX_SIGNATURE_BYTES: usize = 16_384;
const DIGEST_LEN: usize = 48;

fn invalid(at: usize) -> RecordError {
    RecordError::new(RecordErrorKind::InvalidValue, at)
}
fn malformed(at: usize) -> RecordError {
    RecordError::new(RecordErrorKind::Malformed, at)
}
fn sha384(bytes: &[u8]) -> [u8; DIGEST_LEN] {
    let digest = digest::digest(&digest::SHA384, bytes);
    let mut out = [0u8; DIGEST_LEN];
    out.copy_from_slice(digest.as_ref());
    out
}
fn nonzero(value: &[u8]) -> bool {
    value.iter().any(|byte| *byte != 0)
}
fn placeholder(value: &[u8]) -> bool {
    let lower = value
        .iter()
        .map(|byte| byte.to_ascii_lowercase())
        .collect::<Vec<_>>();
    lower.windows(11).any(|window| window == b"placeholder")
        || lower.windows(9).any(|window| window == b"synthetic")
        || lower.windows(8).any(|window| window == b"internal")
}
fn valid_field(value: &[u8]) -> bool {
    !value.is_empty() && value.len() <= MAX_TERMS_FIELD_BYTES && !placeholder(value)
}
fn validate_list(values: &[Vec<u8>]) -> bool {
    !values.is_empty()
        && values.len() <= MAX_TERMS_LIST_ITEMS
        && values.iter().all(|value| valid_field(value))
        && values.windows(2).all(|pair| {
            pair.first()
                .is_some_and(|first| pair.last().is_some_and(|last| first < last))
        })
}
fn put_list(out: &mut Vec<u8>, values: &[Vec<u8>]) -> Result<(), RecordError> {
    put_n(out, values.len())?;
    for value in values {
        put_b(out, value)?;
    }
    Ok(())
}
fn read_list(reader: &mut Reader<'_>) -> Result<Vec<Vec<u8>>, RecordError> {
    let at = reader.pos();
    let count = usize::try_from(reader.n()?).map_err(|_| malformed(at))?;
    if count > MAX_TERMS_LIST_ITEMS {
        return Err(malformed(at));
    }
    let mut values = Vec::with_capacity(count);
    for _ in 0..count {
        values.push(reader.b_max(MAX_TERMS_FIELD_BYTES)?.bytes.to_vec());
    }
    if !validate_list(&values) {
        return Err(invalid(at));
    }
    Ok(values)
}
fn decode_classes(
    reader: &mut Reader<'_>,
    required: bool,
) -> Result<BTreeSet<EvidenceClass>, RecordError> {
    let at = reader.pos();
    let count = usize::try_from(reader.n()?).map_err(|_| malformed(at))?;
    if count > MAX_TERMS_LIST_ITEMS {
        return Err(malformed(at));
    }
    let mut classes = BTreeSet::new();
    let mut previous = None;
    for _ in 0..count {
        let item_at = reader.pos();
        let code = reader.u64()?;
        if previous.is_some_and(|old| code <= old) {
            return Err(invalid(item_at));
        }
        previous = Some(code);
        classes.insert(EvidenceClass::from_code(code, item_at).map_err(|_| invalid(item_at))?);
    }
    if required && classes.is_empty() {
        return Err(invalid(at));
    }
    Ok(classes)
}

/// Versioned tenant-specific external custody terms.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalTermsV1 {
    /// Exact tenant covered by the terms.
    pub tenant_id: [u8; 16],
    /// Deployment environment. External terms must say production.
    pub environment: Vec<u8>,
    /// Named cohort.
    pub cohort: Vec<u8>,
    /// Exact hosted scope.
    pub scope: HostedScope,
    /// Monotonic terms revision.
    pub revision: u64,
    /// Prior terms digest, or zero for revision one.
    pub predecessor_digest: [u8; DIGEST_LEN],
    /// Effective interval in trusted service milliseconds.
    pub effective_start_ms: u64,
    /// Exclusive end of the effective interval.
    pub effective_end_ms: u64,
    /// Data classes admitted by this decision.
    pub allowed_data_classes: BTreeSet<EvidenceClass>,
    /// Data classes explicitly excluded.
    pub excluded_data_classes: BTreeSet<EvidenceClass>,
    /// Approved locations.
    pub locations: Vec<Vec<u8>>,
    /// Data and backup custodians.
    pub custodians: Vec<Vec<u8>>,
    /// Key lifecycle policy.
    pub key_policy: Vec<u8>,
    /// Backup custody policy.
    pub backup_policy: Vec<u8>,
    /// Actual operator independence and failure-domain evidence.
    pub operator_independence: Vec<u8>,
    /// Service limits.
    pub limits: Vec<u8>,
    /// Abuse handling.
    pub abuse_rules: Vec<u8>,
    /// Retention term.
    pub retention_ms: u64,
    /// Inclusive cancellation export window.
    pub cancellation_export_ms: u64,
    /// Purge lag.
    pub purge_lag_ms: u64,
    /// Backup deadline.
    pub backup_deadline_ms: u64,
    /// Permitted residual markers after purge.
    pub permitted_residual_markers: Vec<Vec<u8>>,
    /// Recovery targets.
    pub recovery_targets: Vec<Vec<u8>>,
    /// Accountable incident owner.
    pub incident_owner: Vec<u8>,
    /// Incident contact path.
    pub incident_contact: Vec<u8>,
    /// Notification deadline.
    pub notification_deadline_ms: u64,
    /// Escalation deadline.
    pub escalation_deadline_ms: u64,
    /// Legal/compliance review.
    pub legal_review: Vec<u8>,
    /// Permitted claims.
    pub permitted_claims: Vec<u8>,
    /// Continue criteria.
    pub continue_criteria: Vec<u8>,
    /// Revise criteria.
    pub revise_criteria: Vec<u8>,
    /// Stop criteria.
    pub stop_criteria: Vec<u8>,
}

impl ExternalTermsV1 {
    /// Validates every required design 5.1 field.
    pub fn validate(&self) -> Result<(), ExternalAdmissionError> {
        if self.revision == 0 || self.effective_start_ms >= self.effective_end_ms {
            return Err(ExternalAdmissionError::InvalidTerms(
                "revision-or-effective-interval",
            ));
        }
        if (self.revision == 1 && nonzero(&self.predecessor_digest))
            || (self.revision > 1 && !nonzero(&self.predecessor_digest))
        {
            return Err(ExternalAdmissionError::InvalidTerms("predecessor"));
        }
        let fields = [
            &self.environment,
            &self.cohort,
            &self.key_policy,
            &self.backup_policy,
            &self.operator_independence,
            &self.limits,
            &self.abuse_rules,
            &self.incident_owner,
            &self.incident_contact,
            &self.legal_review,
            &self.permitted_claims,
            &self.continue_criteria,
            &self.revise_criteria,
            &self.stop_criteria,
        ];
        if fields.iter().any(|field| !valid_field(field)) {
            return Err(ExternalAdmissionError::InvalidTerms("required-field"));
        }
        if !self
            .environment
            .as_slice()
            .eq_ignore_ascii_case(b"production")
        {
            return Err(ExternalAdmissionError::InvalidTerms("external-environment"));
        }
        if self.allowed_data_classes.is_empty()
            || self.allowed_data_classes.len() > MAX_TERMS_LIST_ITEMS
            || self.excluded_data_classes.len() > MAX_TERMS_LIST_ITEMS
            || self
                .allowed_data_classes
                .iter()
                .any(|class| self.excluded_data_classes.contains(class))
        {
            return Err(ExternalAdmissionError::InvalidTerms("data-class-set"));
        }
        if !validate_list(&self.locations)
            || !validate_list(&self.custodians)
            || !validate_list(&self.permitted_residual_markers)
            || !validate_list(&self.recovery_targets)
        {
            return Err(ExternalAdmissionError::InvalidTerms(
                "custody-or-recovery-list",
            ));
        }
        if self.retention_ms == 0
            || self.cancellation_export_ms == 0
            || self.purge_lag_ms == 0
            || self.backup_deadline_ms == 0
            || self.notification_deadline_ms == 0
            || self.escalation_deadline_ms == 0
            || self
                .effective_start_ms
                .checked_add(self.retention_ms)
                .is_none()
            || self
                .effective_start_ms
                .checked_add(self.purge_lag_ms)
                .is_none()
        {
            return Err(ExternalAdmissionError::InvalidTerms("deadline"));
        }
        Ok(())
    }

    /// Encodes canonical terms bytes.
    pub fn encode_vec(&self) -> Result<Vec<u8>, RecordError> {
        let mut out = Vec::new();
        out.extend_from_slice(EXTERNAL_TERMS_TAG);
        put_b(&mut out, &self.tenant_id)?;
        put_b(&mut out, &self.environment)?;
        put_b(&mut out, &self.cohort)?;
        self.scope.encode(&mut out)?;
        put_u64(&mut out, self.revision);
        put_b(&mut out, &self.predecessor_digest)?;
        put_u64(&mut out, self.effective_start_ms);
        put_u64(&mut out, self.effective_end_ms);
        put_n(&mut out, self.allowed_data_classes.len())?;
        for class in &self.allowed_data_classes {
            put_u64(&mut out, class.code());
        }
        put_n(&mut out, self.excluded_data_classes.len())?;
        for class in &self.excluded_data_classes {
            put_u64(&mut out, class.code());
        }
        put_list(&mut out, &self.locations)?;
        put_list(&mut out, &self.custodians)?;
        for field in [
            &self.key_policy,
            &self.backup_policy,
            &self.operator_independence,
            &self.limits,
            &self.abuse_rules,
        ] {
            put_b(&mut out, field)?;
        }
        for value in [
            self.retention_ms,
            self.cancellation_export_ms,
            self.purge_lag_ms,
            self.backup_deadline_ms,
        ] {
            put_u64(&mut out, value);
        }
        put_list(&mut out, &self.permitted_residual_markers)?;
        put_list(&mut out, &self.recovery_targets)?;
        put_b(&mut out, &self.incident_owner)?;
        put_b(&mut out, &self.incident_contact)?;
        put_u64(&mut out, self.notification_deadline_ms);
        put_u64(&mut out, self.escalation_deadline_ms);
        for field in [
            &self.legal_review,
            &self.permitted_claims,
            &self.continue_criteria,
            &self.revise_criteria,
            &self.stop_criteria,
        ] {
            put_b(&mut out, field)?;
        }
        check_record_size(&out)?;
        Ok(out)
    }

    /// Digest of canonical terms bytes.
    pub fn digest(&self) -> Result<[u8; DIGEST_LEN], RecordError> {
        Ok(sha384(&self.encode_vec()?))
    }

    /// Strictly decodes and validates canonical terms bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, RecordError> {
        check_record_size(bytes)?;
        let mut reader = Reader::new(bytes);
        reader.tag(EXTERNAL_TERMS_TAG)?;
        let tenant_id = reader.d()?;
        let environment = reader.b_max(MAX_TERMS_FIELD_BYTES)?.bytes.to_vec();
        let cohort = reader.b_max(MAX_TERMS_FIELD_BYTES)?.bytes.to_vec();
        let scope = HostedScope::decode(&mut reader)?;
        let revision = reader.u64()?;
        let predecessor_digest = reader.k()?;
        let effective_start_ms = reader.u64()?;
        let effective_end_ms = reader.u64()?;
        let allowed_data_classes = decode_classes(&mut reader, true)?;
        let excluded_data_classes = decode_classes(&mut reader, false)?;
        let locations = read_list(&mut reader)?;
        let custodians = read_list(&mut reader)?;
        let mut fields = Vec::new();
        for _ in 0..5 {
            fields.push(reader.b_max(MAX_TERMS_FIELD_BYTES)?.bytes.to_vec());
        }
        let retention_ms = reader.u64()?;
        let cancellation_export_ms = reader.u64()?;
        let purge_lag_ms = reader.u64()?;
        let backup_deadline_ms = reader.u64()?;
        let permitted_residual_markers = read_list(&mut reader)?;
        let recovery_targets = read_list(&mut reader)?;
        let incident_owner = reader.b_max(MAX_TERMS_FIELD_BYTES)?.bytes.to_vec();
        let incident_contact = reader.b_max(MAX_TERMS_FIELD_BYTES)?.bytes.to_vec();
        let notification_deadline_ms = reader.u64()?;
        let escalation_deadline_ms = reader.u64()?;
        for _ in 0..5 {
            fields.push(reader.b_max(MAX_TERMS_FIELD_BYTES)?.bytes.to_vec());
        }
        reader.finish()?;
        let terms = Self {
            tenant_id,
            environment,
            cohort,
            scope,
            revision,
            predecessor_digest,
            effective_start_ms,
            effective_end_ms,
            allowed_data_classes,
            excluded_data_classes,
            locations,
            custodians,
            key_policy: fields.remove(0),
            backup_policy: fields.remove(0),
            operator_independence: fields.remove(0),
            limits: fields.remove(0),
            abuse_rules: fields.remove(0),
            retention_ms,
            cancellation_export_ms,
            purge_lag_ms,
            backup_deadline_ms,
            permitted_residual_markers,
            recovery_targets,
            incident_owner,
            incident_contact,
            notification_deadline_ms,
            escalation_deadline_ms,
            legal_review: fields.remove(0),
            permitted_claims: fields.remove(0),
            continue_criteria: fields.remove(0),
            revise_criteria: fields.remove(0),
            stop_criteria: fields.remove(0),
        };
        terms.validate().map_err(|_| malformed(0))?;
        Ok(terms)
    }
}

/// One independently authenticated human signature fact.
#[allow(missing_docs)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct G1Signature {
    pub signer_identity: Vec<u8>,
    pub signer_key_id: [u8; DIGEST_LEN],
    pub signed_terms_digest: [u8; DIGEST_LEN],
    pub signature: Vec<u8>,
    /// Untrusted wire-decoded claim; callers at the service boundary must
    /// cryptographically verify `signature` against a pinned public key and
    /// overwrite this flag before admitting an operation.
    pub signature_valid: bool,
    pub human_verified: bool,
    pub independent: bool,
    pub exact_scope: bool,
}
impl G1Signature {
    fn valid(&self) -> bool {
        !self.signer_identity.is_empty()
            && self.signer_identity.len() <= MAX_SIGNER_ID_BYTES
            && !placeholder(&self.signer_identity)
            && nonzero(&self.signer_key_id)
            && nonzero(&self.signed_terms_digest)
            && !self.signature.is_empty()
            && self.signature.len() <= MAX_SIGNATURE_BYTES
            && self.signature_valid
            && self.human_verified
            && self.independent
            && self.exact_scope
    }

    fn encode(&self, out: &mut Vec<u8>) -> Result<(), RecordError> {
        put_b(out, &self.signer_identity)?;
        put_b(out, &self.signer_key_id)?;
        put_b(out, &self.signed_terms_digest)?;
        put_b(out, &self.signature)?;
        for flag in [
            self.signature_valid,
            self.human_verified,
            self.independent,
            self.exact_scope,
        ] {
            put_u64(out, u64::from(flag));
        }
        Ok(())
    }

    fn decode(reader: &mut Reader<'_>) -> Result<Self, RecordError> {
        let signer_identity = reader.b_max(MAX_SIGNER_ID_BYTES)?.bytes.to_vec();
        let signer_key_id = reader.k()?;
        let signed_terms_digest = reader.k()?;
        let signature = reader.b_max(MAX_SIGNATURE_BYTES)?.bytes.to_vec();
        let mut flags = [false; 4];
        for flag in &mut flags {
            *flag = match reader.u64()? {
                0 => false,
                1 => true,
                _ => return Err(invalid(reader.pos().saturating_sub(8))),
            };
        }
        Ok(Self {
            signer_identity,
            signer_key_id,
            signed_terms_digest,
            signature,
            signature_valid: flags[0],
            human_verified: flags[1],
            independent: flags[2],
            exact_scope: flags[3],
        })
    }
}

/// Tenant acknowledgement of the exact terms revision.
#[allow(missing_docs)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantConsent {
    pub tenant_id: [u8; 16],
    pub revision: u64,
    pub accepted_at_ms: u64,
    pub accepted_terms_digest: [u8; DIGEST_LEN],
    pub accepted: bool,
    /// Untrusted wire-decoded claim; callers at the service boundary must
    /// cryptographically verify `signature` against a pinned public key and
    /// overwrite this flag before admitting an operation.
    pub signature_valid: bool,
    pub exact_scope: bool,
    pub signature: Vec<u8>,
}

impl TenantConsent {
    fn encode(&self, out: &mut Vec<u8>) -> Result<(), RecordError> {
        put_b(out, &self.tenant_id)?;
        put_u64(out, self.revision);
        put_u64(out, self.accepted_at_ms);
        put_b(out, &self.accepted_terms_digest)?;
        put_u64(out, u64::from(self.accepted));
        put_u64(out, u64::from(self.signature_valid));
        put_u64(out, u64::from(self.exact_scope));
        put_b(out, &self.signature)?;
        Ok(())
    }

    fn decode(reader: &mut Reader<'_>) -> Result<Self, RecordError> {
        let tenant_id = reader.d()?;
        let revision = reader.u64()?;
        let accepted_at_ms = reader.u64()?;
        let accepted_terms_digest = reader.k()?;
        let accepted = match reader.u64()? {
            0 => false,
            1 => true,
            _ => return Err(invalid(reader.pos().saturating_sub(8))),
        };
        let signature_valid = match reader.u64()? {
            0 => false,
            1 => true,
            _ => return Err(invalid(reader.pos().saturating_sub(8))),
        };
        let exact_scope = match reader.u64()? {
            0 => false,
            1 => true,
            _ => return Err(invalid(reader.pos().saturating_sub(8))),
        };
        let signature = reader.b_max(MAX_SIGNATURE_BYTES)?.bytes.to_vec();
        Ok(Self {
            tenant_id,
            revision,
            accepted_at_ms,
            accepted_terms_digest,
            accepted,
            signature_valid,
            exact_scope,
            signature,
        })
    }
}

/// Pilot disposition required before external admission.
#[allow(missing_docs)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum G2Disposition {
    Continue,
    Revise,
    Stop,
    Pending,
}

impl G2Disposition {
    const fn code(self) -> u64 {
        match self {
            Self::Continue => 1,
            Self::Revise => 2,
            Self::Stop => 3,
            Self::Pending => 4,
        }
    }

    fn from_code(code: u64, at: usize) -> Result<Self, RecordError> {
        match code {
            1 => Ok(Self::Continue),
            2 => Ok(Self::Revise),
            3 => Ok(Self::Stop),
            4 => Ok(Self::Pending),
            _ => Err(invalid(at)),
        }
    }
}

/// Explicit named-cohort rollout authority.
#[allow(missing_docs)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RolloutAuthority {
    pub cohort: Vec<u8>,
    pub terms_digest: [u8; DIGEST_LEN],
    pub build_digest: [u8; DIGEST_LEN],
    pub authorized: bool,
    pub exact_scope: bool,
}

impl RolloutAuthority {
    fn encode(&self, out: &mut Vec<u8>) -> Result<(), RecordError> {
        put_b(out, &self.cohort)?;
        put_b(out, &self.terms_digest)?;
        put_b(out, &self.build_digest)?;
        put_u64(out, u64::from(self.authorized));
        put_u64(out, u64::from(self.exact_scope));
        Ok(())
    }

    fn decode(reader: &mut Reader<'_>) -> Result<Self, RecordError> {
        let cohort = reader.b_max(MAX_TERMS_FIELD_BYTES)?.bytes.to_vec();
        let terms_digest = reader.k()?;
        let build_digest = reader.k()?;
        let authorized = match reader.u64()? {
            0 => false,
            1 => true,
            _ => return Err(invalid(reader.pos().saturating_sub(8))),
        };
        let exact_scope = match reader.u64()? {
            0 => false,
            1 => true,
            _ => return Err(invalid(reader.pos().saturating_sub(8))),
        };
        Ok(Self {
            cohort,
            terms_digest,
            build_digest,
            authorized,
            exact_scope,
        })
    }
}

/// Complete signed approval packet for one external terms revision.
#[allow(missing_docs)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalApprovalV1 {
    pub tenant_id: [u8; 16],
    pub revision: u64,
    pub terms_digest: [u8; DIGEST_LEN],
    pub founder: G1Signature,
    pub operations: G1Signature,
    pub legal: G1Signature,
    pub tenant_consent: TenantConsent,
    pub g2: G2Disposition,
    pub rollout: RolloutAuthority,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub revoked_at_ms: Option<u64>,
}

impl ExternalApprovalV1 {
    /// Encodes the bounded canonical approval packet.
    pub fn encode_vec(&self) -> Result<Vec<u8>, RecordError> {
        let mut out = Vec::new();
        out.extend_from_slice(EXTERNAL_APPROVAL_TAG);
        put_b(&mut out, &self.tenant_id)?;
        put_u64(&mut out, self.revision);
        put_b(&mut out, &self.terms_digest)?;
        self.founder.encode(&mut out)?;
        self.operations.encode(&mut out)?;
        self.legal.encode(&mut out)?;
        self.tenant_consent.encode(&mut out)?;
        put_u64(&mut out, self.g2.code());
        self.rollout.encode(&mut out)?;
        put_u64(&mut out, self.issued_at_ms);
        put_u64(&mut out, self.expires_at_ms);
        match self.revoked_at_ms {
            None => put_u64(&mut out, 0),
            Some(time) => {
                put_u64(&mut out, 1);
                put_u64(&mut out, time);
            }
        }
        check_record_size(&out)?;
        Ok(out)
    }

    /// Strictly decodes a canonical approval packet.
    pub fn decode(bytes: &[u8]) -> Result<Self, RecordError> {
        check_record_size(bytes)?;
        let mut reader = Reader::new(bytes);
        reader.tag(EXTERNAL_APPROVAL_TAG)?;
        let tenant_id = reader.d()?;
        let revision = reader.u64()?;
        let terms_digest = reader.k()?;
        let founder = G1Signature::decode(&mut reader)?;
        let operations = G1Signature::decode(&mut reader)?;
        let legal = G1Signature::decode(&mut reader)?;
        let tenant_consent = TenantConsent::decode(&mut reader)?;
        let g2_at = reader.pos();
        let g2 = G2Disposition::from_code(reader.u64()?, g2_at)?;
        let rollout = RolloutAuthority::decode(&mut reader)?;
        let issued_at_ms = reader.u64()?;
        let expires_at_ms = reader.u64()?;
        let revoked_at_ms = match reader.u64()? {
            0 => None,
            1 => Some(reader.u64()?),
            _ => return Err(invalid(reader.pos().saturating_sub(8))),
        };
        reader.finish()?;
        Ok(Self {
            tenant_id,
            revision,
            terms_digest,
            founder,
            operations,
            legal,
            tenant_consent,
            g2,
            rollout,
            issued_at_ms,
            expires_at_ms,
            revoked_at_ms,
        })
    }
}

/// Local pins and the trusted service-time interval used by admission.
#[allow(missing_docs)]
#[derive(Debug, Clone, Copy)]
pub struct ExternalAdmissionContext<'a> {
    pub tenant_id: [u8; 16],
    pub scope: &'a HostedScope,
    pub revision: u64,
    pub terms_digest: Option<[u8; DIGEST_LEN]>,
    pub build_digest: Option<[u8; DIGEST_LEN]>,
    pub trusted_time: TimeIntervalMs,
    pub revoked_signer_keys: &'a BTreeSet<[u8; DIGEST_LEN]>,
}

/// Successful external admission.
#[allow(missing_docs)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExternalAdmission {
    terms_digest: [u8; DIGEST_LEN],
    revision: u64,
    tenant_id: [u8; 16],
}

impl ExternalAdmission {
    /// Digest of the admitted terms.
    pub const fn terms_digest(&self) -> &[u8; DIGEST_LEN] {
        &self.terms_digest
    }
    /// Admitted revision.
    pub const fn revision(&self) -> u64 {
        self.revision
    }
    /// Admitted tenant identifier.
    pub const fn tenant_id(&self) -> &[u8; 16] {
        &self.tenant_id
    }
}

/// Payload tied to successful admission.
#[allow(missing_docs)]
#[derive(Debug, PartialEq, Eq)]
pub struct AdmittedPayload<T> {
    admission: ExternalAdmission,
    payload: T,
}

impl<T> AdmittedPayload<T> {
    /// Successful admission receipt.
    pub const fn admission(&self) -> &ExternalAdmission {
        &self.admission
    }
    /// Payload produced only after admission succeeded.
    pub fn payload(&self) -> &T {
        &self.payload
    }
    /// Consumes the result and returns its payload.
    pub fn into_payload(self) -> T {
        self.payload
    }
}

/// Stable external admission refusal.
#[allow(missing_docs)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExternalAdmissionError {
    InvalidTerms(&'static str),
    InvalidApproval(&'static str),
    DigestMismatch,
    ScopeMismatch,
    MissingSigner(&'static str),
    RevokedSigner(&'static str),
    TenantConsentMissing,
    G2NotContinue,
    RolloutAuthorityMissing,
    Expired,
    Revoked,
    PayloadNotAdmitted,
}
impl ExternalAdmissionError {
    /// Stable machine-readable refusal code.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidTerms(_) => "ERR_EXTERNAL_TERMS_INVALID",
            Self::InvalidApproval(_) => "ERR_EXTERNAL_APPROVAL_INVALID",
            Self::DigestMismatch => "ERR_EXTERNAL_TERMS_DIGEST",
            Self::ScopeMismatch => "ERR_EXTERNAL_SCOPE",
            Self::MissingSigner(_) => "ERR_EXTERNAL_SIGNER_MISSING",
            Self::RevokedSigner(_) => "ERR_EXTERNAL_SIGNER_REVOKED",
            Self::TenantConsentMissing => "ERR_EXTERNAL_TENANT_CONSENT",
            Self::G2NotContinue => "ERR_EXTERNAL_G2",
            Self::RolloutAuthorityMissing => "ERR_EXTERNAL_ROLLOUT",
            Self::Expired => "ERR_EXTERNAL_APPROVAL_EXPIRED",
            Self::Revoked => "ERR_EXTERNAL_APPROVAL_REVOKED",
            Self::PayloadNotAdmitted => "ERR_EXTERNAL_PAYLOAD_NOT_ADMITTED",
        }
    }
}
impl fmt::Display for ExternalAdmissionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTerms(field) | Self::InvalidApproval(field) => {
                write!(f, "{} at {field}", self.code())
            }
            _ => f.write_str(self.code()),
        }
    }
}
impl std::error::Error for ExternalAdmissionError {}

/// Evaluates all external G1 predicates.
pub fn evaluate_external_admission(
    terms: &ExternalTermsV1,
    approval: &ExternalApprovalV1,
    context: ExternalAdmissionContext<'_>,
) -> Result<ExternalAdmission, ExternalAdmissionError> {
    terms.validate()?;
    let digest = terms
        .digest()
        .map_err(|_| ExternalAdmissionError::InvalidTerms("digest"))?;
    if approval.tenant_id != terms.tenant_id
        || approval.revision != terms.revision
        || approval.terms_digest != digest
    {
        return Err(ExternalAdmissionError::DigestMismatch);
    }
    if context.tenant_id != terms.tenant_id
        || context.scope != &terms.scope
        || context.revision != terms.revision
        || context.terms_digest != Some(digest)
    {
        return Err(ExternalAdmissionError::ScopeMismatch);
    }
    for (name, signature) in [
        ("founder", &approval.founder),
        ("operations", &approval.operations),
        ("legal", &approval.legal),
    ] {
        if !signature.valid() {
            return Err(ExternalAdmissionError::MissingSigner(name));
        }
        if signature.signed_terms_digest != digest {
            return Err(ExternalAdmissionError::DigestMismatch);
        }
        if context
            .revoked_signer_keys
            .contains(&signature.signer_key_id)
        {
            return Err(ExternalAdmissionError::RevokedSigner(name));
        }
    }
    let identities = [
        approval.founder.signer_identity.as_slice(),
        approval.operations.signer_identity.as_slice(),
        approval.legal.signer_identity.as_slice(),
    ];
    let keys = [
        approval.founder.signer_key_id,
        approval.operations.signer_key_id,
        approval.legal.signer_key_id,
    ];
    if identities[0] == identities[1]
        || identities[0] == identities[2]
        || identities[1] == identities[2]
        || keys[0] == keys[1]
        || keys[0] == keys[2]
        || keys[1] == keys[2]
    {
        return Err(ExternalAdmissionError::InvalidApproval("signer-separation"));
    }
    let consent = &approval.tenant_consent;
    if !consent.accepted
        || consent.tenant_id != terms.tenant_id
        || consent.revision != terms.revision
        || !consent.signature_valid
        || !consent.exact_scope
        || consent.signature.is_empty()
        || consent.signature.len() > MAX_SIGNATURE_BYTES
        || consent.accepted_terms_digest != digest
        || consent.accepted_at_ms > context.trusted_time.start_ms()
    {
        return Err(ExternalAdmissionError::TenantConsentMissing);
    }
    if approval.g2 != G2Disposition::Continue {
        return Err(ExternalAdmissionError::G2NotContinue);
    }
    if !approval.rollout.authorized
        || !approval.rollout.exact_scope
        || approval.rollout.cohort != terms.cohort
        || approval.rollout.terms_digest != digest
        || !nonzero(&approval.rollout.build_digest)
        || context.build_digest != Some(approval.rollout.build_digest)
    {
        return Err(ExternalAdmissionError::RolloutAuthorityMissing);
    }
    if approval
        .revoked_at_ms
        .is_some_and(|value| value <= context.trusted_time.end_ms())
    {
        return Err(ExternalAdmissionError::Revoked);
    }
    if approval.issued_at_ms < terms.effective_start_ms
        || approval.expires_at_ms > terms.effective_end_ms
        || context.trusted_time.start_ms() < terms.effective_start_ms
        || context.trusted_time.end_ms() >= terms.effective_end_ms
        || context.trusted_time.start_ms() < approval.issued_at_ms
        || context.trusted_time.end_ms() >= approval.expires_at_ms
    {
        return Err(ExternalAdmissionError::Expired);
    }
    Ok(ExternalAdmission {
        terms_digest: digest,
        revision: terms.revision,
        tenant_id: terms.tenant_id,
    })
}

/// Checks admission before exposing payload bytes.
pub fn admit_payload<T>(
    terms: &ExternalTermsV1,
    approval: &ExternalApprovalV1,
    context: ExternalAdmissionContext<'_>,
    load_payload: impl FnOnce() -> T,
) -> Result<AdmittedPayload<T>, ExternalAdmissionError> {
    let admission = evaluate_external_admission(terms, approval, context)?;
    Ok(AdmittedPayload {
        admission,
        payload: load_payload(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqvcs_wire::hosted_enrollment::{HostedRepositoryIdentity, HostedScope};
    fn scope() -> HostedScope {
        HostedScope::new(
            [1; 16],
            HostedRepositoryIdentity::new([2; 16], 5, b"sha384".to_vec(), b"strict".to_vec())
                .unwrap(),
            [3; 16],
            [4; 16],
            b"main".to_vec(),
        )
        .unwrap()
    }
    fn terms() -> ExternalTermsV1 {
        let mut allowed = BTreeSet::new();
        allowed.insert(EvidenceClass::EnrollmentMetadata);
        ExternalTermsV1 {
            tenant_id: [9; 16],
            environment: b"production".to_vec(),
            cohort: b"tenant-a".to_vec(),
            scope: scope(),
            revision: 1,
            predecessor_digest: [0; 48],
            effective_start_ms: 10,
            effective_end_ms: 1000,
            allowed_data_classes: allowed,
            excluded_data_classes: BTreeSet::new(),
            locations: vec![b"us-east".to_vec()],
            custodians: vec![b"custody-a".to_vec()],
            key_policy: b"separate scoped keys".to_vec(),
            backup_policy: b"independent backup custody".to_vec(),
            operator_independence: b"verified failure domains".to_vec(),
            limits: b"bounded".to_vec(),
            abuse_rules: b"stop on abuse".to_vec(),
            retention_ms: 100,
            cancellation_export_ms: 50,
            purge_lag_ms: 10,
            backup_deadline_ms: 20,
            permitted_residual_markers: vec![b"deletion-marker".to_vec()],
            recovery_targets: vec![b"rpo-1h".to_vec()],
            incident_owner: b"owner".to_vec(),
            incident_contact: b"oncall".to_vec(),
            notification_deadline_ms: 10,
            escalation_deadline_ms: 20,
            legal_review: b"review-1".to_vec(),
            permitted_claims: b"claims".to_vec(),
            continue_criteria: b"continue".to_vec(),
            revise_criteria: b"revise".to_vec(),
            stop_criteria: b"stop".to_vec(),
        }
    }
    fn signature(seed: u8) -> G1Signature {
        G1Signature {
            signer_identity: vec![seed],
            signer_key_id: [seed; 48],
            signed_terms_digest: [7; 48],
            signature: vec![seed; 4],
            signature_valid: true,
            human_verified: true,
            independent: true,
            exact_scope: true,
        }
    }
    fn signature_for(t: &ExternalTermsV1, seed: u8) -> G1Signature {
        let mut value = signature(seed);
        value.signed_terms_digest = t.digest().unwrap();
        value
    }
    fn approval(t: &ExternalTermsV1) -> ExternalApprovalV1 {
        ExternalApprovalV1 {
            tenant_id: t.tenant_id,
            revision: t.revision,
            terms_digest: t.digest().unwrap(),
            founder: signature_for(t, 1),
            operations: signature_for(t, 2),
            legal: signature_for(t, 3),
            tenant_consent: TenantConsent {
                tenant_id: t.tenant_id,
                revision: t.revision,
                accepted_at_ms: 11,
                accepted_terms_digest: t.digest().unwrap(),
                accepted: true,
                signature_valid: true,
                exact_scope: true,
                signature: vec![4],
            },
            g2: G2Disposition::Continue,
            rollout: RolloutAuthority {
                cohort: t.cohort.clone(),
                terms_digest: t.digest().unwrap(),
                build_digest: [5; 48],
                authorized: true,
                exact_scope: true,
            },
            issued_at_ms: 10,
            expires_at_ms: 100,
            revoked_at_ms: None,
        }
    }
    fn context_interval<'a>(
        t: &'a ExternalTermsV1,
        start_ms: u64,
        end_ms: u64,
        revoked: &'a BTreeSet<[u8; 48]>,
    ) -> ExternalAdmissionContext<'a> {
        ExternalAdmissionContext {
            tenant_id: t.tenant_id,
            scope: &t.scope,
            revision: t.revision,
            terms_digest: Some(t.digest().unwrap()),
            build_digest: Some([5; 48]),
            trusted_time: TimeIntervalMs::new(start_ms, end_ms).unwrap(),
            revoked_signer_keys: revoked,
        }
    }
    fn context<'a>(
        t: &'a ExternalTermsV1,
        now: u64,
        revoked: &'a BTreeSet<[u8; 48]>,
    ) -> ExternalAdmissionContext<'a> {
        context_interval(t, now, now, revoked)
    }
    fn approval_reader<'a>(bytes: &'a [u8]) -> Reader<'a> {
        let mut reader = Reader::new(bytes);
        reader.tag(EXTERNAL_APPROVAL_TAG).unwrap();
        reader.d().unwrap();
        reader.u64().unwrap();
        reader.k().unwrap();
        reader
    }
    fn first_signature_flag_offset(bytes: &[u8]) -> usize {
        let mut reader = approval_reader(bytes);
        reader.b_max(MAX_SIGNER_ID_BYTES).unwrap();
        reader.k().unwrap();
        reader.k().unwrap();
        reader.b_max(MAX_SIGNATURE_BYTES).unwrap();
        reader.pos() + 7
    }
    fn g2_value_offset(bytes: &[u8]) -> usize {
        let mut reader = approval_reader(bytes);
        for _ in 0..3 {
            G1Signature::decode(&mut reader).unwrap();
        }
        TenantConsent::decode(&mut reader).unwrap();
        reader.pos() + 7
    }
    #[test]
    fn valid_admission_is_the_only_payload_path() {
        let t = terms();
        let a = approval(&t);
        let revoked = BTreeSet::new();
        assert_eq!(
            admit_payload(&t, &a, context(&t, 20, &revoked), || b"payload")
                .unwrap()
                .payload,
            b"payload"
        );
    }
    #[test]
    fn pending_g2_denies_before_payload() {
        let t = terms();
        let mut a = approval(&t);
        a.g2 = G2Disposition::Pending;
        let revoked = BTreeSet::new();
        assert_eq!(
            admit_payload(&t, &a, context(&t, 20, &revoked), || b"payload").unwrap_err(),
            ExternalAdmissionError::G2NotContinue
        );
    }
    #[test]
    fn admission_matrix_fails_closed_for_missing_placeholder_altered_stale_and_wrong_scope() {
        let t = terms();
        let revoked = BTreeSet::new();

        let mut a = approval(&t);
        a.legal.signature.clear();
        assert_eq!(
            evaluate_external_admission(&t, &a, context(&t, 20, &revoked)).unwrap_err(),
            ExternalAdmissionError::MissingSigner("legal")
        );

        let mut a = approval(&t);
        a.operations.signer_identity = b"synthetic-operator".to_vec();
        assert_eq!(
            evaluate_external_admission(&t, &a, context(&t, 20, &revoked)).unwrap_err(),
            ExternalAdmissionError::MissingSigner("operations")
        );

        let mut a = approval(&t);
        a.terms_digest[0] ^= 1;
        assert_eq!(
            evaluate_external_admission(&t, &a, context(&t, 20, &revoked)).unwrap_err(),
            ExternalAdmissionError::DigestMismatch
        );

        let mut a = approval(&t);
        a.revision += 1;
        assert_eq!(
            evaluate_external_admission(&t, &a, context(&t, 20, &revoked)).unwrap_err(),
            ExternalAdmissionError::DigestMismatch
        );

        let mut wrong = context(&t, 20, &revoked);
        wrong.terms_digest = None;
        assert_eq!(
            evaluate_external_admission(&t, &approval(&t), wrong).unwrap_err(),
            ExternalAdmissionError::ScopeMismatch
        );

        let other_scope = HostedScope::new(
            [8; 16],
            HostedRepositoryIdentity::new([2; 16], 5, b"sha384".to_vec(), b"strict".to_vec())
                .unwrap(),
            [3; 16],
            [4; 16],
            b"main".to_vec(),
        )
        .unwrap();
        let mut wrong = context(&t, 20, &revoked);
        wrong.scope = &other_scope;
        assert_eq!(
            evaluate_external_admission(&t, &approval(&t), wrong).unwrap_err(),
            ExternalAdmissionError::ScopeMismatch
        );
    }

    #[test]
    fn admission_rejects_wrong_tenant_revision_and_duplicate_signers() {
        let t = terms();
        let revoked = BTreeSet::new();

        let mut wrong_tenant = context(&t, 20, &revoked);
        wrong_tenant.tenant_id = [8; 16];
        assert_eq!(
            evaluate_external_admission(&t, &approval(&t), wrong_tenant).unwrap_err(),
            ExternalAdmissionError::ScopeMismatch
        );

        let mut wrong_revision = context(&t, 20, &revoked);
        wrong_revision.revision += 1;
        assert_eq!(
            evaluate_external_admission(&t, &approval(&t), wrong_revision).unwrap_err(),
            ExternalAdmissionError::ScopeMismatch
        );

        let mut wrong_tenant_approval = approval(&t);
        wrong_tenant_approval.tenant_id = [8; 16];
        assert_eq!(
            evaluate_external_admission(&t, &wrong_tenant_approval, context(&t, 20, &revoked))
                .unwrap_err(),
            ExternalAdmissionError::DigestMismatch
        );

        let mut duplicate_identity = approval(&t);
        duplicate_identity.operations.signer_identity =
            duplicate_identity.founder.signer_identity.clone();
        assert_eq!(
            evaluate_external_admission(&t, &duplicate_identity, context(&t, 20, &revoked))
                .unwrap_err(),
            ExternalAdmissionError::InvalidApproval("signer-separation")
        );

        let mut duplicate_key = approval(&t);
        duplicate_key.legal.signer_key_id = duplicate_key.founder.signer_key_id;
        assert_eq!(
            evaluate_external_admission(&t, &duplicate_key, context(&t, 20, &revoked)).unwrap_err(),
            ExternalAdmissionError::InvalidApproval("signer-separation")
        );
    }

    #[test]
    fn admission_matrix_requires_g2_continue_and_current_nonrevoked_approval() {
        let t = terms();
        let revoked = BTreeSet::new();
        for g2 in [
            G2Disposition::Revise,
            G2Disposition::Stop,
            G2Disposition::Pending,
        ] {
            let mut a = approval(&t);
            a.g2 = g2;
            assert_eq!(
                evaluate_external_admission(&t, &a, context(&t, 20, &revoked)).unwrap_err(),
                ExternalAdmissionError::G2NotContinue
            );
        }
        let mut a = approval(&t);
        a.revoked_at_ms = Some(20);
        assert_eq!(
            evaluate_external_admission(&t, &a, context(&t, 20, &revoked)).unwrap_err(),
            ExternalAdmissionError::Revoked
        );
        let mut a = approval(&t);
        a.expires_at_ms = 20;
        assert_eq!(
            evaluate_external_admission(&t, &a, context(&t, 20, &revoked)).unwrap_err(),
            ExternalAdmissionError::Expired
        );
        let mut early = approval(&t);
        early.tenant_consent.accepted_at_ms = 9;
        assert_eq!(
            evaluate_external_admission(&t, &early, context(&t, 9, &revoked)).unwrap_err(),
            ExternalAdmissionError::Expired
        );
    }

    #[test]
    fn signer_facts_must_be_valid_human_independent_and_exact_scope() {
        let t = terms();
        let revoked = BTreeSet::new();
        let mutations: [fn(&mut G1Signature); 5] = [
            |signature| signature.signature_valid = false,
            |signature| signature.human_verified = false,
            |signature| signature.independent = false,
            |signature| signature.exact_scope = false,
            |signature| signature.signer_key_id = [0; 48],
        ];
        for mutate in mutations {
            let mut a = approval(&t);
            mutate(&mut a.founder);
            assert_eq!(
                evaluate_external_admission(&t, &a, context(&t, 20, &revoked)).unwrap_err(),
                ExternalAdmissionError::MissingSigner("founder")
            );
        }

        let mut a = approval(&t);
        a.operations.signed_terms_digest[0] ^= 1;
        assert_eq!(
            evaluate_external_admission(&t, &a, context(&t, 20, &revoked)).unwrap_err(),
            ExternalAdmissionError::DigestMismatch
        );
    }

    #[test]
    fn tenant_consent_must_match_exact_terms_and_be_current() {
        let t = terms();
        let revoked = BTreeSet::new();
        let mutations: [fn(&mut TenantConsent); 7] = [
            |consent| consent.accepted = false,
            |consent| consent.tenant_id = [8; 16],
            |consent| consent.revision += 1,
            |consent| consent.signature_valid = false,
            |consent| consent.exact_scope = false,
            |consent| consent.signature.clear(),
            |consent| {
                consent.accepted_terms_digest[0] ^= 1;
            },
        ];
        for mutate in mutations {
            let mut a = approval(&t);
            mutate(&mut a.tenant_consent);
            assert_eq!(
                evaluate_external_admission(&t, &a, context(&t, 20, &revoked)).unwrap_err(),
                ExternalAdmissionError::TenantConsentMissing
            );
        }

        let mut future = approval(&t);
        future.tenant_consent.accepted_at_ms = 21;
        assert_eq!(
            evaluate_external_admission(&t, &future, context(&t, 20, &revoked)).unwrap_err(),
            ExternalAdmissionError::TenantConsentMissing
        );

        let mut uncertain = approval(&t);
        uncertain.tenant_consent.accepted_at_ms = 15;
        assert!(evaluate_external_admission(
            &t,
            &uncertain,
            context_interval(&t, 15, 20, &revoked)
        )
        .is_ok());
        assert_eq!(
            evaluate_external_admission(&t, &uncertain, context_interval(&t, 10, 20, &revoked))
                .unwrap_err(),
            ExternalAdmissionError::TenantConsentMissing
        );
    }

    #[test]
    fn rollout_authority_must_cover_exact_cohort_terms_and_build() {
        let t = terms();
        let revoked = BTreeSet::new();
        let mutations: [fn(&mut RolloutAuthority); 5] = [
            |rollout| rollout.authorized = false,
            |rollout| rollout.exact_scope = false,
            |rollout| rollout.cohort = b"other-cohort".to_vec(),
            |rollout| {
                rollout.terms_digest[0] ^= 1;
            },
            |rollout| rollout.build_digest = [0; 48],
        ];
        for mutate in mutations {
            let mut a = approval(&t);
            mutate(&mut a.rollout);
            assert_eq!(
                evaluate_external_admission(&t, &a, context(&t, 20, &revoked)).unwrap_err(),
                ExternalAdmissionError::RolloutAuthorityMissing
            );
        }

        let mut missing_pin = context(&t, 20, &revoked);
        missing_pin.build_digest = None;
        assert_eq!(
            evaluate_external_admission(&t, &approval(&t), missing_pin).unwrap_err(),
            ExternalAdmissionError::RolloutAuthorityMissing
        );
        let mut wrong_pin = context(&t, 20, &revoked);
        wrong_pin.build_digest = Some([6; 48]);
        assert_eq!(
            evaluate_external_admission(&t, &approval(&t), wrong_pin).unwrap_err(),
            ExternalAdmissionError::RolloutAuthorityMissing
        );
    }

    #[test]
    fn trusted_time_interval_must_fit_terms_and_approval() {
        let t = terms();
        let mut a = approval(&t);
        a.tenant_consent.accepted_at_ms = 9;
        let revoked = BTreeSet::new();
        assert!(
            evaluate_external_admission(&t, &a, context_interval(&t, 10, 99, &revoked)).is_ok()
        );
        for (start_ms, end_ms) in [(9, 20), (20, 100), (100, 100)] {
            assert_eq!(
                evaluate_external_admission(
                    &t,
                    &a,
                    context_interval(&t, start_ms, end_ms, &revoked)
                )
                .unwrap_err(),
                ExternalAdmissionError::Expired
            );
        }

        let mut wide = approval(&t);
        wide.expires_at_ms = 1000;
        assert!(
            evaluate_external_admission(&t, &wide, context_interval(&t, 20, 999, &revoked)).is_ok()
        );
        assert_eq!(
            evaluate_external_admission(&t, &wide, context_interval(&t, 20, 1000, &revoked))
                .unwrap_err(),
            ExternalAdmissionError::Expired
        );

        let mut revoked_during_interval = approval(&t);
        revoked_during_interval.revoked_at_ms = Some(30);
        assert!(evaluate_external_admission(
            &t,
            &revoked_during_interval,
            context_interval(&t, 20, 29, &revoked)
        )
        .is_ok());
        assert_eq!(
            evaluate_external_admission(
                &t,
                &revoked_during_interval,
                context_interval(&t, 20, 30, &revoked)
            )
            .unwrap_err(),
            ExternalAdmissionError::Revoked
        );
    }

    #[test]
    fn terms_validation_rejects_invalid_class_sets_predecessors_and_deadline_overflow() {
        let mut empty_allowlist = terms();
        empty_allowlist.allowed_data_classes.clear();
        assert_eq!(
            empty_allowlist.validate().unwrap_err(),
            ExternalAdmissionError::InvalidTerms("data-class-set")
        );

        let mut overlapping = terms();
        overlapping
            .excluded_data_classes
            .insert(EvidenceClass::EnrollmentMetadata);
        assert_eq!(
            overlapping.validate().unwrap_err(),
            ExternalAdmissionError::InvalidTerms("data-class-set")
        );

        let mut first_with_predecessor = terms();
        first_with_predecessor.predecessor_digest[0] = 1;
        assert_eq!(
            first_with_predecessor.validate().unwrap_err(),
            ExternalAdmissionError::InvalidTerms("predecessor")
        );

        let mut later_without_predecessor = terms();
        later_without_predecessor.revision = 2;
        assert_eq!(
            later_without_predecessor.validate().unwrap_err(),
            ExternalAdmissionError::InvalidTerms("predecessor")
        );

        let mut overflowing = terms();
        overflowing.effective_start_ms = u64::MAX - 1;
        overflowing.effective_end_ms = u64::MAX;
        overflowing.retention_ms = 2;
        assert_eq!(
            overflowing.validate().unwrap_err(),
            ExternalAdmissionError::InvalidTerms("deadline")
        );
    }

    #[test]
    fn canonical_terms_decoder_rejects_unsupported_classes_and_noncanonical_lists() {
        let t = terms();
        let bytes = t.encode_vec().unwrap();
        let mut unsupported = bytes.clone();
        let mut reader = Reader::new(&bytes);
        reader.tag(EXTERNAL_TERMS_TAG).unwrap();
        reader.d().unwrap();
        reader.b_max(MAX_TERMS_FIELD_BYTES).unwrap();
        reader.b_max(MAX_TERMS_FIELD_BYTES).unwrap();
        HostedScope::decode(&mut reader).unwrap();
        reader.u64().unwrap();
        reader.k().unwrap();
        reader.u64().unwrap();
        reader.u64().unwrap();
        reader.n().unwrap();
        unsupported[reader.pos() + 7] = 99;
        assert_eq!(
            ExternalTermsV1::decode(&unsupported).unwrap_err().kind,
            RecordErrorKind::InvalidValue
        );

        let mut noncanonical = terms();
        noncanonical.locations = vec![b"z".to_vec(), b"a".to_vec()];
        let bytes = noncanonical.encode_vec().unwrap();
        assert_eq!(
            ExternalTermsV1::decode(&bytes).unwrap_err().kind,
            RecordErrorKind::InvalidValue
        );
    }

    #[test]
    fn approval_codec_rejects_invalid_flags_unknown_enums_oversized_values_and_trailing_bytes() {
        let t = terms();
        let approval = approval(&t);
        let bytes = approval.encode_vec().unwrap();
        assert_eq!(ExternalApprovalV1::decode(&bytes).unwrap(), approval);

        let mut invalid_flag = bytes.clone();
        let flag_at = first_signature_flag_offset(&invalid_flag);
        invalid_flag[flag_at] = 2;
        assert_eq!(
            ExternalApprovalV1::decode(&invalid_flag).unwrap_err().kind,
            RecordErrorKind::InvalidValue
        );

        let mut unknown_g2 = bytes.clone();
        let g2_at = g2_value_offset(&unknown_g2);
        unknown_g2[g2_at] = 9;
        assert_eq!(
            ExternalApprovalV1::decode(&unknown_g2).unwrap_err().kind,
            RecordErrorKind::InvalidValue
        );

        let mut trailing = bytes.clone();
        trailing.push(0);
        assert_eq!(
            ExternalApprovalV1::decode(&trailing).unwrap_err().kind,
            RecordErrorKind::TrailingBytes
        );

        let mut oversized_model = approval;
        oversized_model.founder.signer_identity = vec![1; MAX_SIGNER_ID_BYTES + 1];
        let oversized = oversized_model.encode_vec().unwrap();
        assert_eq!(
            ExternalApprovalV1::decode(&oversized).unwrap_err().kind,
            RecordErrorKind::Malformed
        );
    }

    #[test]
    fn stable_error_codes_match_decision_matrix() {
        assert_eq!(
            ExternalAdmissionError::InvalidTerms("field").code(),
            "ERR_EXTERNAL_TERMS_INVALID"
        );
        assert_eq!(
            ExternalAdmissionError::InvalidApproval("field").code(),
            "ERR_EXTERNAL_APPROVAL_INVALID"
        );
        assert_eq!(
            ExternalAdmissionError::DigestMismatch.code(),
            "ERR_EXTERNAL_TERMS_DIGEST"
        );
        assert_eq!(
            ExternalAdmissionError::ScopeMismatch.code(),
            "ERR_EXTERNAL_SCOPE"
        );
        assert_eq!(
            ExternalAdmissionError::MissingSigner("founder").code(),
            "ERR_EXTERNAL_SIGNER_MISSING"
        );
        assert_eq!(
            ExternalAdmissionError::RevokedSigner("founder").code(),
            "ERR_EXTERNAL_SIGNER_REVOKED"
        );
        assert_eq!(
            ExternalAdmissionError::TenantConsentMissing.code(),
            "ERR_EXTERNAL_TENANT_CONSENT"
        );
        assert_eq!(
            ExternalAdmissionError::G2NotContinue.code(),
            "ERR_EXTERNAL_G2"
        );
        assert_eq!(
            ExternalAdmissionError::RolloutAuthorityMissing.code(),
            "ERR_EXTERNAL_ROLLOUT"
        );
        assert_eq!(
            ExternalAdmissionError::Expired.code(),
            "ERR_EXTERNAL_APPROVAL_EXPIRED"
        );
        assert_eq!(
            ExternalAdmissionError::Revoked.code(),
            "ERR_EXTERNAL_APPROVAL_REVOKED"
        );
    }

    #[test]
    fn payload_loader_is_never_called_when_admission_fails() {
        let t = terms();
        let mut a = approval(&t);
        a.tenant_consent.accepted = false;
        let revoked = BTreeSet::new();
        let mut loaded = false;
        let result = admit_payload(&t, &a, context(&t, 20, &revoked), || {
            loaded = true;
            b"payload"
        });
        assert_eq!(
            result.unwrap_err(),
            ExternalAdmissionError::TenantConsentMissing
        );
        assert!(!loaded);
    }

    #[test]
    fn terms_reject_placeholders_and_nonproduction_environment() {
        let mut t = terms();
        t.operator_independence = b"placeholder evidence".to_vec();
        assert!(matches!(
            t.validate(),
            Err(ExternalAdmissionError::InvalidTerms(_))
        ));
        let mut t = terms();
        t.environment = b"staging".to_vec();
        assert_eq!(
            t.validate().unwrap_err(),
            ExternalAdmissionError::InvalidTerms("external-environment")
        );
    }
    #[test]
    fn canonical_terms_round_trip_and_mutation_refusal() {
        let t = terms();
        let bytes = t.encode_vec().unwrap();
        assert_eq!(ExternalTermsV1::decode(&bytes).unwrap(), t);
        let mut altered = bytes;
        altered[0] ^= 1;
        assert!(ExternalTermsV1::decode(&altered).is_err());
        let approval = approval(&t);
        let approval_bytes = approval.encode_vec().unwrap();
        assert_eq!(
            ExternalApprovalV1::decode(&approval_bytes).unwrap(),
            approval
        );
    }
    #[test]
    fn revoked_signer_and_expired_approval_deny() {
        let t = terms();
        let a = approval(&t);
        let mut revoked = BTreeSet::new();
        revoked.insert(a.founder.signer_key_id);
        assert_eq!(
            evaluate_external_admission(&t, &a, context(&t, 20, &revoked)).unwrap_err(),
            ExternalAdmissionError::RevokedSigner("founder")
        );
        let empty = BTreeSet::new();
        assert_eq!(
            evaluate_external_admission(&t, &a, context(&t, 100, &empty)).unwrap_err(),
            ExternalAdmissionError::Expired
        );
    }
}
