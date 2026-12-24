//! Canonical signed enrollment bundle format for self-hosted appliances.
//!
//! A team administrator's appliance bootstrap exports a signed enrollment
//! bundle carrying the team scope, trusted policy publisher key, grants,
//! transfer choices, evidence classes, retention terms, and appliance TLS
//! coordinates. Developers pass `--from-bundle <file-or-https-url>` to
//! `ord hosted preview` and `ord hosted enroll` instead of manually typing
//! raw 16-byte and 48-byte hexadecimal flags.
//!
//! This module is sans-I/O and handles canonical serialization and parsing.
//! Cryptographic signature creation and verification are performed by callers
//! using `pqvcs-kernel`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::hosted_enrollment::{
    EnrollmentPreview, EvidenceClass, HostedEnrollmentError, HostedGrant, HostedRepositoryIdentity,
    HostedScope, RetentionTerms, TransferChoices, TransferKind,
};
use crate::rec_codec::{put_b, put_n, put_u64, RecordError};

/// Exact schema identifier for text-encoded signed enrollment bundles.
pub const BUNDLE_SCHEMA: &str = "pqvcs/hosted-enrollment-bundle/v1";
/// Domain-separated canonical prefix signed by the policy publisher key.
pub const BUNDLE_SIGNING_DOMAIN: &[u8] = b"pqvcs/hosted-enrollment-bundle/v1\0";
/// Maximum decoded size of a publisher public key file inside a bundle.
pub const MAX_BUNDLE_PUBKEY_BYTES: usize = 16_384;
/// Maximum decoded size of a DER root CA certificate inside a bundle.
pub const MAX_BUNDLE_CERT_BYTES: usize = 32_768;
/// Maximum decoded size of a post-quantum signature inside a bundle.
pub const MAX_BUNDLE_SIGNATURE_BYTES: usize = 32_768;
/// Maximum text bundle bytes accepted on decode.
pub const MAX_BUNDLE_TEXT_BYTES: usize = 262_144;

/// Errors returned while decoding or validating a signed enrollment bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostedBundleError {
    /// The text representation or field shape is invalid.
    Malformed(&'static str),
    /// The bundle parameters violate enrollment invariants.
    Enrollment(HostedEnrollmentError),
}

impl fmt::Display for HostedBundleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(field) => write!(f, "malformed enrollment bundle: {field}"),
            Self::Enrollment(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for HostedBundleError {}

impl From<HostedEnrollmentError> for HostedBundleError {
    fn from(value: HostedEnrollmentError) -> Self {
        Self::Enrollment(value)
    }
}

/// Unsigned enrollment bundle payload covered by the publisher's signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollmentBundlePayload {
    /// Hosted team identifier (16 bytes).
    pub team_id: [u8; 16],
    /// Optional repository identifier; when `Some`, enrollment is restricted to that repository.
    pub repository_id: Option<[u8; 16]>,
    /// Authority journal identifier (16 bytes).
    pub authority_journal_id: [u8; 16],
    /// Target log or ref identifier (16 bytes).
    pub target_log_id: [u8; 16],
    /// Canonical branch or target name bytes.
    pub target: Vec<u8>,
    /// 48-byte key identifier of the trusted policy publisher.
    pub trusted_policy_publisher: [u8; 48],
    /// Encoded `pqvcs/publickey/v1` bytes for the trusted policy publisher.
    pub publisher_public_key: Vec<u8>,
    /// 48-byte policy-pinned witness roster digest.
    pub witness_roster_digest: [u8; 48],
    /// Requested independent grants.
    pub requested_grants: BTreeSet<HostedGrant>,
    /// Opted-in transfer classes.
    pub transfer_choices: TransferChoices,
    /// Approved evidence classes.
    pub selected_evidence: BTreeSet<EvidenceClass>,
    /// Retention and post-cancellation export terms.
    pub retention_terms: RetentionTerms,
    /// Appliance TLS endpoint (`host:port` or `ip:port`).
    pub endpoint: String,
    /// Expected TLS 1.3 service identity (DNS name / SNI).
    pub service_identity: String,
    /// Appliance root CA certificate in DER format.
    pub ca_cert_der: Vec<u8>,
    /// Expected SHA-384 digest of the appliance leaf TLS certificate.
    pub service_leaf_digest: [u8; 48],
}

impl EnrollmentBundlePayload {
    /// Validates all structural bounds on the bundle payload.
    pub fn validate(&self) -> Result<(), HostedBundleError> {
        if self.target.is_empty() || self.target.len() > 4_096 {
            return Err(HostedBundleError::Malformed("target"));
        }
        if self.publisher_public_key.is_empty()
            || self.publisher_public_key.len() > MAX_BUNDLE_PUBKEY_BYTES
        {
            return Err(HostedBundleError::Malformed("publisher_public_key"));
        }
        if self.requested_grants.is_empty() {
            return Err(HostedBundleError::Malformed("grants"));
        }
        if !self.transfer_choices.any() {
            return Err(HostedBundleError::Malformed("transfers"));
        }
        if self.selected_evidence.is_empty() {
            return Err(HostedBundleError::Malformed("evidence"));
        }
        if self.endpoint.is_empty()
            || self.endpoint.len() > 256
            || self.endpoint.chars().any(char::is_whitespace)
        {
            return Err(HostedBundleError::Malformed("endpoint"));
        }
        if self.service_identity.is_empty()
            || self.service_identity.len() > 253
            || self.service_identity.chars().any(char::is_whitespace)
        {
            return Err(HostedBundleError::Malformed("service_identity"));
        }
        if self.ca_cert_der.is_empty() || self.ca_cert_der.len() > MAX_BUNDLE_CERT_BYTES {
            return Err(HostedBundleError::Malformed("ca_cert_der"));
        }
        Ok(())
    }

    /// Produces the exact canonical domain-separated bytes signed by the publisher key.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, RecordError> {
        let mut out = Vec::with_capacity(512);
        out.extend_from_slice(BUNDLE_SIGNING_DOMAIN);
        put_b(&mut out, &self.team_id)?;
        match self.repository_id {
            Some(repo_id) => {
                put_u64(&mut out, 1);
                put_b(&mut out, &repo_id)?;
            }
            None => {
                put_u64(&mut out, 0);
            }
        }
        put_b(&mut out, &self.authority_journal_id)?;
        put_b(&mut out, &self.target_log_id)?;
        put_b(&mut out, &self.target)?;
        put_b(&mut out, &self.trusted_policy_publisher)?;
        put_b(&mut out, &self.publisher_public_key)?;
        put_b(&mut out, &self.witness_roster_digest)?;
        put_n(&mut out, self.requested_grants.len())?;
        for grant in &self.requested_grants {
            put_b(&mut out, grant.name().as_bytes())?;
        }
        put_u64(
            &mut out,
            u64::from(self.transfer_choices.policy_distribution),
        );
        put_u64(
            &mut out,
            u64::from(self.transfer_choices.witness_operations),
        );
        put_u64(
            &mut out,
            u64::from(self.transfer_choices.evidence_retention),
        );
        put_u64(&mut out, u64::from(self.transfer_choices.review_sharing));
        put_n(&mut out, self.selected_evidence.len())?;
        for class in &self.selected_evidence {
            put_b(&mut out, class.name().as_bytes())?;
        }
        put_u64(&mut out, self.retention_terms.retention_ms);
        put_u64(&mut out, self.retention_terms.cancellation_export_ms);
        put_b(&mut out, self.endpoint.as_bytes())?;
        put_b(&mut out, self.service_identity.as_bytes())?;
        put_b(&mut out, &self.ca_cert_der)?;
        put_b(&mut out, &self.service_leaf_digest)?;
        Ok(out)
    }

    /// Builds the canonical `EnrollmentPreview` bound to `repository`.
    pub fn to_preview(
        &self,
        repository: HostedRepositoryIdentity,
    ) -> Result<EnrollmentPreview, HostedBundleError> {
        self.validate()?;
        if let Some(expected_repo) = self.repository_id {
            if expected_repo != repository.repository_id {
                return Err(HostedBundleError::Malformed(
                    "bundle repository_id does not match this repository",
                ));
            }
        }
        let scope = HostedScope::new(
            self.team_id,
            repository,
            self.authority_journal_id,
            self.target_log_id,
            self.target.clone(),
        )?;
        Ok(EnrollmentPreview::new(
            scope,
            self.trusted_policy_publisher,
            self.requested_grants.clone(),
            self.transfer_choices,
            self.selected_evidence.clone(),
            self.retention_terms,
            self.witness_roster_digest,
        )?)
    }
}

/// Signed enrollment bundle exported by the appliance bootstrap and consumed by `ord hosted`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedEnrollmentBundle {
    /// Canonical unsigned payload.
    pub payload: EnrollmentBundlePayload,
    /// Signature algorithm identifier bytes (e.g. `SigAlgorithm::id()`).
    pub signature_algorithm: Vec<u8>,
    /// Raw signature bytes over `payload.canonical_bytes()`.
    pub signature: Vec<u8>,
}

impl SignedEnrollmentBundle {
    /// Encodes the signed bundle into the canonical line-oriented text format.
    pub fn encode_text(&self) -> Result<String, HostedBundleError> {
        self.payload.validate()?;
        if self.signature_algorithm.is_empty()
            || self.signature.is_empty()
            || self.signature.len() > MAX_BUNDLE_SIGNATURE_BYTES
        {
            return Err(HostedBundleError::Malformed("signature"));
        }
        let target_str = std::str::from_utf8(&self.payload.target)
            .map_err(|_| HostedBundleError::Malformed("target utf8"))?;
        let grants = self
            .payload
            .requested_grants
            .iter()
            .map(|grant| grant.name())
            .collect::<Vec<_>>()
            .join(",");
        let mut transfers = Vec::new();
        for (enabled, kind) in [
            (
                self.payload.transfer_choices.policy_distribution,
                TransferKind::PolicyDistribution,
            ),
            (
                self.payload.transfer_choices.witness_operations,
                TransferKind::WitnessOperations,
            ),
            (
                self.payload.transfer_choices.evidence_retention,
                TransferKind::EvidenceRetention,
            ),
            (
                self.payload.transfer_choices.review_sharing,
                TransferKind::ReviewSharing,
            ),
        ] {
            if enabled {
                transfers.push(kind.name());
            }
        }
        let evidence = self
            .payload
            .selected_evidence
            .iter()
            .map(|class| class.name())
            .collect::<Vec<_>>()
            .join(",");
        let sig_alg = std::str::from_utf8(&self.signature_algorithm)
            .map_err(|_| HostedBundleError::Malformed("signature_algorithm utf8"))?;

        let mut out = String::new();
        out.push_str("schema = ");
        out.push_str(BUNDLE_SCHEMA);
        out.push('\n');
        out.push_str("team = ");
        out.push_str(&hex_encode(&self.payload.team_id));
        out.push('\n');
        if let Some(repo_id) = self.payload.repository_id {
            out.push_str("repository = ");
            out.push_str(&hex_encode(&repo_id));
            out.push('\n');
        }
        out.push_str("authority_journal = ");
        out.push_str(&hex_encode(&self.payload.authority_journal_id));
        out.push('\n');
        out.push_str("target_log = ");
        out.push_str(&hex_encode(&self.payload.target_log_id));
        out.push('\n');
        out.push_str("target = ");
        out.push_str(target_str);
        out.push('\n');
        out.push_str("trusted_policy_publisher = ");
        out.push_str(&hex_encode(&self.payload.trusted_policy_publisher));
        out.push('\n');
        out.push_str("publisher_public_key_hex = ");
        out.push_str(&hex_encode(&self.payload.publisher_public_key));
        out.push('\n');
        out.push_str("witness_roster_digest = ");
        out.push_str(&hex_encode(&self.payload.witness_roster_digest));
        out.push('\n');
        out.push_str("grants = ");
        out.push_str(&grants);
        out.push('\n');
        out.push_str("transfers = ");
        out.push_str(&transfers.join(","));
        out.push('\n');
        out.push_str("evidence = ");
        out.push_str(&evidence);
        out.push('\n');
        out.push_str("retention_ms = ");
        out.push_str(&self.payload.retention_terms.retention_ms.to_string());
        out.push('\n');
        out.push_str("cancellation_export_ms = ");
        out.push_str(
            &self
                .payload
                .retention_terms
                .cancellation_export_ms
                .to_string(),
        );
        out.push('\n');
        out.push_str("endpoint = ");
        out.push_str(&self.payload.endpoint);
        out.push('\n');
        out.push_str("service_identity = ");
        out.push_str(&self.payload.service_identity);
        out.push('\n');
        out.push_str("ca_cert_der_hex = ");
        out.push_str(&hex_encode(&self.payload.ca_cert_der));
        out.push('\n');
        out.push_str("service_leaf_digest = ");
        out.push_str(&hex_encode(&self.payload.service_leaf_digest));
        out.push('\n');
        out.push_str("signature_algorithm = ");
        out.push_str(sig_alg);
        out.push('\n');
        out.push_str("signature_hex = ");
        out.push_str(&hex_encode(&self.signature));
        out.push('\n');
        Ok(out)
    }

    /// Decodes a signed enrollment bundle from its line-oriented text format.
    pub fn decode_text(input: &str) -> Result<Self, HostedBundleError> {
        if input.len() > MAX_BUNDLE_TEXT_BYTES {
            return Err(HostedBundleError::Malformed("bundle exceeds size limit"));
        }
        let mut map: BTreeMap<&str, &str> = BTreeMap::new();
        for raw_line in input.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                return Err(HostedBundleError::Malformed("line missing '='"));
            };
            let key = key.trim();
            let value = value.trim();
            if map.insert(key, value).is_some() {
                return Err(HostedBundleError::Malformed("duplicate bundle key"));
            }
        }
        let req = |k: &'static str| -> Result<&str, HostedBundleError> {
            map.get(k).copied().ok_or(HostedBundleError::Malformed(k))
        };
        if req("schema")? != BUNDLE_SCHEMA {
            return Err(HostedBundleError::Malformed("schema"));
        }
        let team_id = hex_array::<16>(req("team")?, "team")?;
        let repository_id = match map.get("repository").copied() {
            Some(val) if !val.is_empty() => Some(hex_array::<16>(val, "repository")?),
            _ => None,
        };
        let authority_journal_id = hex_array::<16>(req("authority_journal")?, "authority_journal")?;
        let target_log_id = hex_array::<16>(req("target_log")?, "target_log")?;
        let target = req("target")?.as_bytes().to_vec();
        let trusted_policy_publisher =
            hex_array::<48>(req("trusted_policy_publisher")?, "trusted_policy_publisher")?;
        let publisher_public_key =
            hex_decode(req("publisher_public_key_hex")?, "publisher_public_key_hex")?;
        let witness_roster_digest =
            hex_array::<48>(req("witness_roster_digest")?, "witness_roster_digest")?;

        let mut requested_grants = BTreeSet::new();
        for item in req("grants")?.split(',') {
            let trimmed = item.trim();
            if trimmed.is_empty() {
                continue;
            }
            let grant =
                HostedGrant::parse(trimmed).ok_or(HostedBundleError::Malformed("unknown grant"))?;
            requested_grants.insert(grant);
        }

        let mut transfer_choices = TransferChoices::none();
        for item in req("transfers")?.split(',') {
            let trimmed = item.trim();
            if trimmed.is_empty() {
                continue;
            }
            let transfer = TransferKind::parse(trimmed)
                .ok_or(HostedBundleError::Malformed("unknown transfer"))?;
            transfer_choices = transfer_choices.with(transfer);
        }

        let mut selected_evidence = BTreeSet::new();
        for item in req("evidence")?.split(',') {
            let trimmed = item.trim();
            if trimmed.is_empty() {
                continue;
            }
            let class = EvidenceClass::parse(trimmed)
                .ok_or(HostedBundleError::Malformed("unknown evidence class"))?;
            selected_evidence.insert(class);
        }

        let retention_ms = req("retention_ms")?
            .parse::<u64>()
            .map_err(|_| HostedBundleError::Malformed("retention_ms"))?;
        let cancellation_export_ms = req("cancellation_export_ms")?
            .parse::<u64>()
            .map_err(|_| HostedBundleError::Malformed("cancellation_export_ms"))?;
        let endpoint = req("endpoint")?.to_owned();
        let service_identity = req("service_identity")?.to_owned();
        let ca_cert_der = hex_decode(req("ca_cert_der_hex")?, "ca_cert_der_hex")?;
        let service_leaf_digest =
            hex_array::<48>(req("service_leaf_digest")?, "service_leaf_digest")?;
        let signature_algorithm = req("signature_algorithm")?.as_bytes().to_vec();
        let signature = hex_decode(req("signature_hex")?, "signature_hex")?;

        let payload = EnrollmentBundlePayload {
            team_id,
            repository_id,
            authority_journal_id,
            target_log_id,
            target,
            trusted_policy_publisher,
            publisher_public_key,
            witness_roster_digest,
            requested_grants,
            transfer_choices,
            selected_evidence,
            retention_terms: RetentionTerms {
                retention_ms,
                cancellation_export_ms,
            },
            endpoint,
            service_identity,
            ca_cert_der,
            service_leaf_digest,
        };
        payload.validate()?;
        if signature_algorithm.is_empty()
            || signature.is_empty()
            || signature.len() > MAX_BUNDLE_SIGNATURE_BYTES
        {
            return Err(HostedBundleError::Malformed("signature"));
        }
        Ok(Self {
            payload,
            signature_algorithm,
            signature,
        })
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        let hi = usize::from(b >> 4);
        let lo = usize::from(b & 0x0f);
        if let (Some(&h), Some(&l)) = (DIGITS.get(hi), DIGITS.get(lo)) {
            out.push(char::from(h));
            out.push(char::from(l));
        }
    }
    out
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte.saturating_sub(b'0')),
        b'a'..=b'f' => Some(byte.saturating_sub(b'a').saturating_add(10)),
        b'A'..=b'F' => Some(byte.saturating_sub(b'A').saturating_add(10)),
        _ => None,
    }
}

fn hex_decode(text: &str, field: &'static str) -> Result<Vec<u8>, HostedBundleError> {
    let bytes = text.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(2) {
        return Err(HostedBundleError::Malformed(field));
    }
    let (pairs, remainder) = bytes.as_chunks::<2>();
    if !remainder.is_empty() {
        return Err(HostedBundleError::Malformed(field));
    }
    let mut out = Vec::with_capacity(pairs.len());
    for &[hi_byte, lo_byte] in pairs {
        let hi = hex_nibble(hi_byte).ok_or(HostedBundleError::Malformed(field))?;
        let lo = hex_nibble(lo_byte).ok_or(HostedBundleError::Malformed(field))?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_array<const N: usize>(
    text: &str,
    field: &'static str,
) -> Result<[u8; N], HostedBundleError> {
    let decoded = hex_decode(text, field)?;
    decoded
        .try_into()
        .map_err(|_| HostedBundleError::Malformed(field))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_bundle() -> SignedEnrollmentBundle {
        SignedEnrollmentBundle {
            payload: EnrollmentBundlePayload {
                team_id: [1; 16],
                repository_id: Some([2; 16]),
                authority_journal_id: [3; 16],
                target_log_id: [4; 16],
                target: b"refs/heads/main".to_vec(),
                trusted_policy_publisher: [5; 48],
                publisher_public_key: vec![0xaa; 64],
                witness_roster_digest: [6; 48],
                requested_grants: BTreeSet::from([
                    HostedGrant::EnrolledReader,
                    HostedGrant::EvidenceWriter,
                ]),
                transfer_choices: TransferChoices::none()
                    .with(TransferKind::PolicyDistribution)
                    .with(TransferKind::EvidenceRetention),
                selected_evidence: BTreeSet::from([
                    EvidenceClass::PolicyReleases,
                    EvidenceClass::AcceptedProofBytes,
                ]),
                retention_terms: RetentionTerms {
                    retention_ms: 86_400_000,
                    cancellation_export_ms: 3_600_000,
                },
                endpoint: "127.0.0.1:8443".to_owned(),
                service_identity: "appliance.ordinality.local".to_owned(),
                ca_cert_der: vec![0x30, 0x82, 0x01, 0x0a],
                service_leaf_digest: [7; 48],
            },
            signature_algorithm: b"pqvcs-sig-composite-v1".to_vec(),
            signature: vec![0xbb; 96],
        }
    }

    #[test]
    fn bundle_round_trips_text_and_canonical_bytes() {
        let bundle = sample_bundle();
        let text = bundle.encode_text().unwrap();
        let decoded = SignedEnrollmentBundle::decode_text(&text).unwrap();
        assert_eq!(bundle, decoded);
        assert_eq!(
            bundle.payload.canonical_bytes().unwrap(),
            decoded.payload.canonical_bytes().unwrap()
        );
    }

    #[test]
    fn bundle_to_preview_checks_optional_repository_id() {
        let bundle = sample_bundle();
        let matching = HostedRepositoryIdentity::new(
            [2; 16],
            1,
            b"sha384".to_vec(),
            b"pqvcs-profile-default-v1".to_vec(),
        )
        .unwrap();
        let preview = bundle.payload.to_preview(matching).unwrap();
        assert_eq!(preview.scope.team_id, [1; 16]);
        assert_eq!(preview.trusted_policy_publisher, [5; 48]);

        let wrong = HostedRepositoryIdentity::new(
            [9; 16],
            1,
            b"sha384".to_vec(),
            b"pqvcs-profile-default-v1".to_vec(),
        )
        .unwrap();
        assert!(bundle.payload.to_preview(wrong).is_err());
    }
}
