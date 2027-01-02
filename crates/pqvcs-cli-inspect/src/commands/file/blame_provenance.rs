//! Structured cryptographic provenance resolution, JSON serialization, and
//! compact human markers for `ord blame` / `ord file annotate`.

use pqvcs_kernel::crypto::KeyId;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use crate::commands::log::{hex_prefix, Listing, HEX_PREFIX, RUN_PREFIX};
use crate::commands::provenance_trust::DelegatorTrust;
use crate::display::escape_cow;
use crate::json::{JsonObject, JsonSink};
use crate::ops::OpIndex;
use crate::term::Style;

/// Classification of the signer responsible for an attributed line's revision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BlameSignerKind {
    Human,
    Agent,
    WorkingCopy,
    Unknown,
}

impl BlameSignerKind {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Human => "human",
            Self::Agent => "agent",
            Self::WorkingCopy => "working_copy",
            Self::Unknown => "unknown",
        }
    }
}

/// Canonical trust status for an attributed line's originating revision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BlameTrustStatus {
    Trusted,
    Untrusted,
    Revoked,
    Unsaved,
}

impl BlameTrustStatus {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Trusted => "trusted",
            Self::Untrusted => "untrusted",
            Self::Revoked => "revoked",
            Self::Unsaved => "unsaved",
        }
    }
}

/// Structured provenance computed once per unique originating revision in `ord blame`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BlameProvenance {
    pub(crate) signer_kind: BlameSignerKind,
    pub(crate) key_id: Option<KeyId>,
    pub(crate) is_local_device: bool,
    pub(crate) label: Option<String>,
    pub(crate) trusted: bool,
    pub(crate) revoked: bool,
    pub(crate) revocation_reason: Option<String>,
    pub(crate) trust_status: BlameTrustStatus,
    pub(crate) operation_tag: Option<&'static str>,
    pub(crate) run_id: Option<Vec<u8>>,
    pub(crate) workload: Option<Vec<u8>>,
    pub(crate) delegator: Option<DelegatorTrust>,
}

impl BlameProvenance {
    /// Returns the compact, plain ASCII marker for CLI human blame output.
    pub(crate) const fn compact_marker(&self) -> &'static str {
        match (self.signer_kind, self.trust_status) {
            (BlameSignerKind::WorkingCopy, _) | (_, BlameTrustStatus::Unsaved) => "[WC]",
            (BlameSignerKind::Human, BlameTrustStatus::Trusted) => "[H:ok]",
            (BlameSignerKind::Human, BlameTrustStatus::Revoked) => "[H:!]",
            (BlameSignerKind::Human, BlameTrustStatus::Untrusted) => "[H:?]",
            (BlameSignerKind::Agent, BlameTrustStatus::Trusted) => "[A:ok]",
            (BlameSignerKind::Agent, BlameTrustStatus::Revoked) => "[A:!]",
            (BlameSignerKind::Agent, BlameTrustStatus::Untrusted) => "[A:?]",
            (BlameSignerKind::Unknown, _) => "[?:?]",
        }
    }

    /// Applies terminal styling to a pre-padded compact marker string.
    pub(crate) fn style_marker(&self, padded: &str, style: Style) -> String {
        match (self.signer_kind, self.trust_status) {
            (BlameSignerKind::WorkingCopy, _) | (_, BlameTrustStatus::Unsaved) => {
                style.working_copy(padded)
            }
            (_, BlameTrustStatus::Revoked) => style.warning(padded),
            (BlameSignerKind::Human, BlameTrustStatus::Trusted) => style.ok(padded),
            (BlameSignerKind::Agent, BlameTrustStatus::Trusted) => style.branch_badge(padded),
            (BlameSignerKind::Agent, BlameTrustStatus::Untrusted) => style.warning(padded),
            (BlameSignerKind::Human, BlameTrustStatus::Untrusted)
            | (BlameSignerKind::Unknown, _) => style.dim(padded),
        }
    }
}

/// Resolves structured provenance for a single unique originating revision without
/// running full repository history verification.
pub(crate) fn resolve_blame_provenance<S: ObjectStore>(
    idx: &OpIndex,
    listing: &mut Listing<'_, S>,
    origin_id: &ObjectId,
    target_rev_id: &ObjectId,
    persisted_wc_rev_id: Option<&ObjectId>,
) -> BlameProvenance {
    // Lines introduced by an unsaved ephemeral working-copy overlay have no creator
    // operation in the log yet and report an explicit working-copy state.
    if origin_id == target_rev_id
        && persisted_wc_rev_id.is_some()
        && idx.creator(origin_id).is_none()
    {
        return BlameProvenance {
            signer_kind: BlameSignerKind::WorkingCopy,
            key_id: None,
            is_local_device: false,
            label: None,
            trusted: false,
            revoked: false,
            revocation_reason: None,
            trust_status: BlameTrustStatus::Unsaved,
            operation_tag: None,
            run_id: None,
            workload: None,
            delegator: None,
        };
    }

    let Some(op) = idx.creator(origin_id) else {
        return BlameProvenance {
            signer_kind: BlameSignerKind::Unknown,
            key_id: None,
            is_local_device: false,
            label: None,
            trusted: false,
            revoked: false,
            revocation_reason: None,
            trust_status: BlameTrustStatus::Untrusted,
            operation_tag: None,
            run_id: None,
            workload: None,
            delegator: None,
        };
    };

    let operation_tag = match op.op_type {
        op_type::RESCUE => Some("rescue"),
        op_type::RUN_CLOSED => Some("run_closed"),
        _ => None,
    };

    if let Some(run_id) = &op.run {
        let named = listing
            .operation_details(op.position)
            .ok()
            .and_then(|d| d.delegation.clone());
        let (workload, delegator_key) = match named
            .and_then(|n| crate::commands::log::read_delegation(listing.repo, run_id, &n))
        {
            Some(rec) => (Some(rec.workload), Some(rec.delegator)),
            None => (listing.workload(op, run_id), None),
        };
        let trust = listing.trust();
        let delegator_revoked = delegator_key.is_some_and(|dk| trust.is_revoked(&dk));
        let delegator_trusted =
            !delegator_revoked && delegator_key.is_some_and(|dk| trust.is_trusted(&dk));
        let delegator_reason = delegator_key.and_then(|dk| {
            if trust.is_revoked(&dk) {
                trust.revocation_reason(&dk).map(str::to_owned)
            } else {
                None
            }
        });
        let delegator = DelegatorTrust {
            key_id: delegator_key,
            label: delegator_key.and_then(|dk| trust.label(&dk).map(str::to_owned)),
            trusted: delegator_trusted,
            revoked: delegator_revoked,
            revocation_reason: delegator_reason.clone(),
        };

        let agent_revoked = trust.is_revoked(&op.signer);
        let revoked = agent_revoked || delegator.revoked;
        let revocation_reason = if agent_revoked {
            trust.revocation_reason(&op.signer).map(str::to_owned)
        } else {
            delegator_reason
        };
        let trusted = !revoked && (trust.is_trusted(&op.signer) || delegator.trusted);
        let trust_status = if revoked {
            BlameTrustStatus::Revoked
        } else if trusted {
            BlameTrustStatus::Trusted
        } else {
            BlameTrustStatus::Untrusted
        };

        return BlameProvenance {
            signer_kind: BlameSignerKind::Agent,
            key_id: Some(op.signer),
            is_local_device: false,
            label: None,
            trusted,
            revoked,
            revocation_reason,
            trust_status,
            operation_tag,
            run_id: Some(run_id.clone()),
            workload,
            delegator: Some(delegator),
        };
    }

    let trust = listing.trust();
    let revoked = trust.is_revoked(&op.signer);
    let trusted = !revoked && trust.is_trusted(&op.signer);
    let revocation_reason = if revoked {
        trust.revocation_reason(&op.signer).map(str::to_owned)
    } else {
        None
    };
    let trust_status = if revoked {
        BlameTrustStatus::Revoked
    } else if trusted {
        BlameTrustStatus::Trusted
    } else {
        BlameTrustStatus::Untrusted
    };

    BlameProvenance {
        signer_kind: BlameSignerKind::Human,
        key_id: Some(op.signer),
        is_local_device: listing.you() == Some(&op.signer),
        label: trust.label(&op.signer).map(str::to_owned),
        trusted,
        revoked,
        revocation_reason,
        trust_status,
        operation_tag,
        run_id: None,
        workload: None,
        delegator: None,
    }
}

/// Writes structured provenance fields into a blame line JSON object using
/// terminology matching `ord provenance --json`.
pub(crate) fn write_blame_provenance_json<S: JsonSink>(
    line: &mut JsonObject<'_, S>,
    prov: &BlameProvenance,
) {
    line.field_object("provenance", |obj| {
        obj.field_str("signer_kind", prov.signer_kind.as_str());
        if let Some(key_id) = &prov.key_id {
            obj.field_str("key_id", &hex::encode(key_id.as_bytes()));
            obj.field_str("key_id_prefix", &hex_prefix(key_id.as_bytes(), HEX_PREFIX));
        } else {
            obj.field_null("key_id");
            obj.field_null("key_id_prefix");
        }
        obj.field_bool("is_local_device", prov.is_local_device);
        obj.field_opt_str("label", prov.label.as_deref());
        obj.field_bool("trusted", prov.trusted);
        obj.field_bool("revoked", prov.revoked);
        obj.field_opt_str("revocation_reason", prov.revocation_reason.as_deref());
        obj.field_str("trust_status", prov.trust_status.as_str());
        obj.field_opt_str("operation_tag", prov.operation_tag);
        if let Some(run_id) = &prov.run_id {
            obj.field_str("run_id", &hex::encode(run_id));
            obj.field_str("run_id_prefix", &hex_prefix(run_id, RUN_PREFIX));
        } else {
            obj.field_null("run_id");
            obj.field_null("run_id_prefix");
        }
        match prov.workload.as_deref() {
            Some(workload) => obj.field_str("workload", &escape_cow(workload)),
            None => obj.field_null("workload"),
        }
        if let Some(del) = &prov.delegator {
            obj.field_object("delegator", |d| {
                if let Some(dk) = &del.key_id {
                    d.field_str("key_id", &hex::encode(dk.as_bytes()));
                    d.field_str("key_id_prefix", &hex_prefix(dk.as_bytes(), HEX_PREFIX));
                } else {
                    d.field_null("key_id");
                    d.field_null("key_id_prefix");
                }
                d.field_opt_str("label", del.label.as_deref());
                d.field_bool("trusted", del.trusted);
                d.field_bool("revoked", del.revoked);
                d.field_opt_str("revocation_reason", del.revocation_reason.as_deref());
                d.field_str("trust_status", del.trust_status());
            });
        } else {
            obj.field_null("delegator");
        }
    });
}

pub(super) fn parse_line_range(spec: &str) -> Result<(usize, usize), crate::error::CliError> {
    use crate::error::CliError;
    let (start_str, end_str) = spec.split_once(',').ok_or_else(|| {
        CliError::InvalidPattern(format!("invalid line range '{spec}': expected START,END"))
    })?;
    let start: usize = start_str.parse().map_err(|_| {
        CliError::InvalidPattern(format!(
            "invalid line range '{spec}': start must be a positive integer"
        ))
    })?;
    let end: usize = end_str.parse().map_err(|_| {
        CliError::InvalidPattern(format!(
            "invalid line range '{spec}': end must be a positive integer"
        ))
    })?;
    if start == 0 || end < start {
        return Err(CliError::InvalidPattern(format!(
            "invalid line range '{spec}': require 1 <= START <= END"
        )));
    }
    Ok((start, end))
}

#[cfg(test)]
mod tests;
