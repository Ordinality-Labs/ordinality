//! Per-revision signature verification and `TrustStore` badge rendering for
//! `ord log --show-signature` and `ord show --show-signature`.
//!
//! Keeps the default read-only path zero-crypto: `TrustStore` lookups are
//! in-memory and cheap, while cryptographic signature + agent delegation
//! verification runs lazily per displayed revision only when `--show-signature`
//! is requested.

use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

use pqvcs_kernel::crypto::{KeyId, PublicKey};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::json::{JsonObject, JsonSink};
use pqvcs_kernel::record::{DelegationRecord, LocalOperationRecord, PublicKeyFile, StoredRecord};

use crate::display::escape;
use crate::ops::{IndexedOp, OpIndex};
use crate::repo::Repo;
use crate::term::Style;
use crate::trust::TrustStore;

/// Maximum signer public key file size read during on-demand verification (64 KiB).
const MAX_SIGNER_FILE_LEN: u64 = 64 * 1024;
/// Maximum agent delegation file size read during on-demand verification (64 KiB).
const MAX_DELEGATION_FILE_LEN: u64 = 64 * 1024;

/// Resolved `TrustStore` status for a revision's signer (and delegator, if agent-signed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TrustStatus {
    Trusted,
    Revoked { reason: Option<String> },
    Untrusted,
    Unknown,
}

impl TrustStatus {
    /// Stable string label for `--json` output.
    pub(crate) const fn as_str(&self) -> &'static str {
        match self {
            Self::Trusted => "trusted",
            Self::Revoked { .. } => "revoked",
            Self::Untrusted => "untrusted",
            Self::Unknown => "unknown",
        }
    }

    /// Optional revocation reason when [`Self::Revoked`].
    pub(crate) fn revocation_reason(&self) -> Option<&str> {
        match self {
            Self::Revoked { reason } => reason.as_deref(),
            _ => None,
        }
    }
}

/// Result of cryptographically verifying a revision's creator operation signature
/// (and agent delegation chain, when applicable).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SigStatus {
    Verified {
        algorithm: String,
        key_id: KeyId,
        delegated_by: Option<KeyId>,
    },
    Invalid {
        reason: String,
    },
    Unsigned,
}

impl SigStatus {
    /// Stable string label for `--json` output.
    pub(crate) const fn as_str(&self) -> &'static str {
        match self {
            Self::Verified { .. } => "verified",
            Self::Invalid { .. } => "invalid",
            Self::Unsigned => "unsigned",
        }
    }
}

/// Combined trust and optional cryptographic signature status for one revision.
#[derive(Debug, Clone)]
pub(crate) struct RevisionTrustAndSig {
    pub(crate) trust: TrustStatus,
    pub(crate) signature: Option<SigStatus>,
}

/// Evaluates `TrustStore` status for a signer (and optional delegator) without
/// performing any cryptographic verification or disk I/O.
pub(crate) fn evaluate_trust(
    trust: &TrustStore,
    signer: Option<&KeyId>,
    delegator: Option<&KeyId>,
) -> TrustStatus {
    let Some(signer_id) = signer else {
        return TrustStatus::Unknown;
    };
    if trust.is_revoked(signer_id) {
        return TrustStatus::Revoked {
            reason: trust.revocation_reason(signer_id).map(str::to_owned),
        };
    }
    if let Some(del_id) = delegator
        && trust.is_revoked(del_id)
    {
        return TrustStatus::Revoked {
            reason: trust.revocation_reason(del_id).map(str::to_owned),
        };
    }
    if trust.is_trusted(signer_id) || delegator.is_some_and(|d| trust.is_trusted(d)) {
        return TrustStatus::Trusted;
    }
    TrustStatus::Untrusted
}

/// Renders a styled trust badge matching `provenance.rs`.
///
/// When `revoked_only` is true (default `ord log` without `--show-signature`),
/// only `[revoked]` / `[revoked: <reason>]` is rendered so normal log output
/// stays clean while revoked-key warnings always surface.
pub(crate) fn render_trust_badge(status: &TrustStatus, style: Style, revoked_only: bool) -> String {
    match status {
        TrustStatus::Revoked { reason: Some(r) } => {
            style.warning(&format!("[revoked: {}]", escape(r.as_bytes())))
        }
        TrustStatus::Revoked { reason: None } => style.warning("[revoked]"),
        TrustStatus::Trusted if !revoked_only => style.ok("[trusted]"),
        TrustStatus::Untrusted if !revoked_only => style.dim("[untrusted]"),
        _ => String::new(),
    }
}

/// Renders a styled cryptographic signature verification badge.
pub(crate) fn render_sig_badge(status: &SigStatus, style: Style) -> String {
    match status {
        SigStatus::Verified { .. } => style.ok("[verified]"),
        SigStatus::Invalid { .. } => style.warning("[invalid]"),
        SigStatus::Unsigned => style.dim("[unsigned]"),
    }
}

/// Renders the space-prefixed trust and optional signature badge suffix for one
/// `ord log` revision row.
pub(crate) fn render_trust_and_sig_suffix(
    info: &RevisionTrustAndSig,
    style: Style,
    show_signature: bool,
) -> String {
    let mut out = String::new();
    let trust = render_trust_badge(&info.trust, style, !show_signature);
    if !trust.is_empty() {
        out.push(' ');
        out.push_str(&trust);
    }
    if let Some(ref sig) = info.signature {
        let rendered = render_sig_badge(sig, style);
        if !rendered.is_empty() {
            out.push(' ');
            out.push_str(&rendered);
        }
    }
    out
}

/// Writes structured `trust` (and, when verified, `signature`) fields into a
/// JSON revision object for `ord log --json` and `ord show --json`.
pub(crate) fn write_trust_and_sig_json<S: JsonSink>(
    obj: &mut JsonObject<'_, S>,
    info: &RevisionTrustAndSig,
) {
    obj.field_object("trust", |t| {
        t.field_str("status", info.trust.as_str());
        t.field_opt_str(
            "revocation_reason",
            info.trust
                .revocation_reason()
                .map(|r| escape(r.as_bytes()))
                .as_deref(),
        );
    });
    if let Some(ref sig) = info.signature {
        obj.field_object("signature", |s| {
            s.field_str("status", sig.as_str());
            match sig {
                SigStatus::Verified {
                    algorithm,
                    key_id,
                    delegated_by,
                } => {
                    s.field_str("algorithm", algorithm);
                    s.field_str("key_id", &hex::encode(key_id.as_bytes()));
                    s.field_opt_str(
                        "delegated_by",
                        delegated_by
                            .as_ref()
                            .map(|k| hex::encode(k.as_bytes()))
                            .as_deref(),
                    );
                    s.field_opt_str("error", None);
                }
                SigStatus::Invalid { reason } => {
                    s.field_opt_str("algorithm", None);
                    s.field_opt_str("key_id", None);
                    s.field_opt_str("delegated_by", None);
                    s.field_str("error", &escape(reason.as_bytes()));
                }
                SigStatus::Unsigned => {
                    s.field_opt_str("algorithm", None);
                    s.field_opt_str("key_id", None);
                    s.field_opt_str("delegated_by", None);
                    s.field_opt_str("error", None);
                }
            }
        });
    }
}

#[derive(Clone)]
struct VerifiedDelegation {
    record: DelegationRecord,
    delegation_id: Vec<u8>,
}

/// Lazy, cached per-operation cryptographic verifier used when `--show-signature`
/// is enabled in `ord log` or `ord show`.
#[derive(Default)]
pub(crate) struct OpSigVerifier {
    signer_keys: HashMap<KeyId, Result<PublicKey, String>>,
    delegations: HashMap<Vec<u8>, Result<VerifiedDelegation, String>>,
    op_results: HashMap<usize, SigStatus>,
}

impl OpSigVerifier {
    /// Evaluates trust and (when `verify_sig` is true) cryptographically verifies
    /// the creator operation of a revision.
    pub(crate) fn evaluate(
        &mut self,
        repo: &Repo,
        idx: &OpIndex,
        trust: &TrustStore,
        creator: Option<&IndexedOp>,
        verify_sig: bool,
    ) -> RevisionTrustAndSig {
        let Some(op) = creator else {
            return RevisionTrustAndSig {
                trust: TrustStatus::Unknown,
                signature: verify_sig.then_some(SigStatus::Unsigned),
            };
        };
        if !verify_sig {
            let trust_status = evaluate_trust(trust, Some(&op.signer), None);
            return RevisionTrustAndSig {
                trust: trust_status,
                signature: None,
            };
        }
        let sig_status = self.verify_op(repo, idx, op);
        let delegator = match &sig_status {
            SigStatus::Verified { delegated_by, .. } => delegated_by.as_ref(),
            _ => None,
        };
        let trust_status = evaluate_trust(trust, Some(&op.signer), delegator);
        RevisionTrustAndSig {
            trust: trust_status,
            signature: Some(sig_status),
        }
    }

    fn verify_op(&mut self, repo: &Repo, idx: &OpIndex, op: &IndexedOp) -> SigStatus {
        if let Some(cached) = self.op_results.get(&op.position) {
            return cached.clone();
        }
        let status = self.verify_op_uncached(repo, idx, op);
        self.op_results.insert(op.position, status.clone());
        status
    }

    fn verify_op_uncached(&mut self, repo: &Repo, idx: &OpIndex, op: &IndexedOp) -> SigStatus {
        let stored = match idx.record(op.position) {
            Ok(s) => s,
            Err(e) => {
                return SigStatus::Invalid {
                    reason: format!("could not read operation record: {e}"),
                };
            }
        };
        let signed = match stored.to_signed::<LocalOperationRecord>() {
            Ok(s) => s,
            Err(e) => {
                return SigStatus::Invalid {
                    reason: format!("operation record is not a signed local operation: {e}"),
                };
            }
        };
        let rec = match signed.decode_record() {
            Ok(r) => r,
            Err(e) => {
                return SigStatus::Invalid {
                    reason: format!("operation payload failed to decode: {e}"),
                };
            }
        };
        let profile = repo.config().profile;
        let is_agent = rec.delegation.is_some() || rec.agent_run.is_some();
        if is_agent {
            let Some(run) = rec.agent_run.as_deref() else {
                return SigStatus::Invalid {
                    reason: "operation names a delegation without an agent run".to_owned(),
                };
            };
            let del = match self.load_and_verify_delegation(repo, run) {
                Ok(d) => d.clone(),
                Err(reason) => return SigStatus::Invalid { reason },
            };
            if rec.signer != del.record.agent_public_key.key_id() {
                return SigStatus::Invalid {
                    reason: "operation signer does not match delegation agent key".to_owned(),
                };
            }
            if rec.delegation.as_deref() != Some(del.delegation_id.as_slice()) {
                return SigStatus::Invalid {
                    reason: "operation does not reference its run's delegation".to_owned(),
                };
            }
            if rec.client_time < del.record.not_before || rec.client_time >= del.record.expiry {
                return SigStatus::Invalid {
                    reason: "operation time is outside its delegation validity window".to_owned(),
                };
            }
            if let Err(e) = signed.verify(profile, &del.record.agent_public_key) {
                return SigStatus::Invalid {
                    reason: format!("agent operation signature verification failed: {e}"),
                };
            }
            let alg = escape(del.record.agent_public_key.alg().id());
            return SigStatus::Verified {
                algorithm: alg,
                key_id: rec.signer,
                delegated_by: Some(del.record.delegator),
            };
        }

        let pk = match self.load_signer_key(repo, rec.signer) {
            Ok(pk) => pk.clone(),
            Err(reason) => return SigStatus::Invalid { reason },
        };
        if let Err(e) = signed.verify(profile, &pk) {
            return SigStatus::Invalid {
                reason: format!("operation signature verification failed: {e}"),
            };
        }
        SigStatus::Verified {
            algorithm: escape(pk.alg().id()),
            key_id: rec.signer,
            delegated_by: None,
        }
    }

    fn load_signer_key(&mut self, repo: &Repo, key_id: KeyId) -> Result<&PublicKey, String> {
        self.signer_keys
            .entry(key_id)
            .or_insert_with(|| read_signer_key(repo, key_id));
        self.signer_keys
            .get(&key_id)
            .ok_or_else(|| "signer key cache miss".to_owned())?
            .as_ref()
            .map_err(Clone::clone)
    }

    fn load_and_verify_delegation(
        &mut self,
        repo: &Repo,
        run: &[u8],
    ) -> Result<&VerifiedDelegation, String> {
        if !self.delegations.contains_key(run) {
            let res = self.verify_delegation_uncached(repo, run);
            self.delegations.insert(run.to_vec(), res);
        }
        self.delegations
            .get(run)
            .ok_or_else(|| "delegation cache miss".to_owned())?
            .as_ref()
            .map_err(Clone::clone)
    }

    fn verify_delegation_uncached(
        &mut self,
        repo: &Repo,
        run: &[u8],
    ) -> Result<VerifiedDelegation, String> {
        let Ok(run16) = <[u8; 16]>::try_from(run) else {
            return Err("agent run ID is not 16 bytes".to_owned());
        };
        let shown = hex::encode(run16);
        let path = repo.dir().join("runs").join(&shown).join("delegation");
        let bytes = read_bounded(&path, MAX_DELEGATION_FILE_LEN).map_err(|e| match e.kind() {
            io::ErrorKind::NotFound => format!("agent run {shown} has no delegation file"),
            io::ErrorKind::InvalidData => format!("delegation for agent run {shown} is too large"),
            _ => format!("could not read delegation for agent run {shown}: {e}"),
        })?;
        let signed = StoredRecord::decode(&bytes)
            .and_then(|s| s.to_signed::<DelegationRecord>())
            .map_err(|e| format!("delegation for agent run {shown} failed to decode: {e}"))?;
        let record = signed.decode_record().map_err(|e| {
            format!("delegation payload for agent run {shown} failed to decode: {e}")
        })?;
        if record.agent_run != run {
            return Err(format!(
                "delegation in agent run {shown} is for another run"
            ));
        }
        let config = repo.config();
        if !record
            .scopes
            .iter()
            .any(|s| s.repository == config.repository)
        {
            return Err(format!(
                "delegation for agent run {shown} does not cover this repository"
            ));
        }
        let delegator_pk = self.load_signer_key(repo, record.delegator)?.clone();
        signed
            .verify(config.profile, &delegator_pk)
            .map_err(|e| format!("delegation signature for agent run {shown} failed: {e}"))?;
        let delegation_id = signed.entry_id(config.hash);
        Ok(VerifiedDelegation {
            record,
            delegation_id,
        })
    }
}

fn read_signer_key(repo: &Repo, key_id: KeyId) -> Result<PublicKey, String> {
    let hex_id = hex::encode(key_id.as_bytes());
    let path = repo.dir().join("signers").join(&hex_id);
    let bytes = read_bounded(&path, MAX_SIGNER_FILE_LEN).map_err(|e| match e.kind() {
        io::ErrorKind::NotFound => format!("signer key file {hex_id} is missing"),
        io::ErrorKind::InvalidData => format!("signer key file {hex_id} is too large"),
        _ => format!("could not read signer key file {hex_id}: {e}"),
    })?;
    let file = PublicKeyFile::decode(&bytes)
        .map_err(|e| format!("signer key file {hex_id} failed to decode: {e}"))?;
    if file.key.key_id() != key_id {
        return Err(format!("signer key file {hex_id} has mismatched Key_ID"));
    }
    Ok(file.key)
}

fn read_bounded(path: &Path, max_len: u64) -> io::Result<Vec<u8>> {
    let file = File::open(path)?;
    let mut out = Vec::new();
    let limit = max_len.saturating_add(1);
    file.take(limit).read_to_end(&mut out)?;
    if (out.len() as u64) > max_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "file exceeds maximum allowed size",
        ));
    }
    Ok(out)
}

#[cfg(test)]
mod tests;
