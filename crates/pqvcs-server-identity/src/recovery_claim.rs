//! Recovery-claim suffix encoding and redemption planning.
//!
//! The wire decoder in [`crate::identity_v2`] owns the kind-8 suffix grammar.
//! [`encode_suffix`] therefore assembles the canonical bytes and replays them
//! through that same crate-private decoder before returning them, so the two
//! directions cannot drift apart. Errors reported by encoding use offsets in
//! the suffix itself (with `recovery.counter` at offset zero).
//!
//! [`plan_redeem`] is the sans-I/O state transition planner for an already
//! decoded suffix. It never mutates the installed state: callers either apply
//! the returned plan as one atomic transaction or discard it unchanged.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::identity_v2::{recovery_suffix, RecoverySuffix, Replacement};
use pqvcs_server_foundation::wire::{Reader, WireError, WireErrorKind};

fn push_u(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn push_d(out: &mut Vec<u8>, value: &[u8; 16]) {
    out.extend_from_slice(&16u32.to_be_bytes());
    out.extend_from_slice(value);
}

fn push_k(out: &mut Vec<u8>, value: &[u8; 48]) {
    out.extend_from_slice(&48u32.to_be_bytes());
    out.extend_from_slice(value);
}

fn too_long(field: &'static str, offset: usize) -> WireError {
    Reader::err_at(WireErrorKind::Malformed, field, offset)
}

fn push_b(out: &mut Vec<u8>, bytes: &[u8], field: &'static str) -> Result<(), WireError> {
    let len = u32::try_from(bytes.len()).map_err(|_| too_long(field, out.len()))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

fn push_count(out: &mut Vec<u8>, count: usize, field: &'static str) -> Result<(), WireError> {
    let count = u32::try_from(count).map_err(|_| too_long(field, out.len()))?;
    out.extend_from_slice(&count.to_be_bytes());
    Ok(())
}

fn encode_row(out: &mut Vec<u8>, row: &crate::identity_v2::RecoveryRow) {
    push_d(out, &row.lineage);
    push_k(out, &row.current_key);
    push_u(out, row.expected_stop_gen);
    push_u(out, row.disposition);
}

fn encode_replacement(replacement: &Replacement) -> Result<Vec<u8>, WireError> {
    let mut out = Vec::new();
    push_d(&mut out, &replacement.fresh_lineage);
    push_b(&mut out, &replacement.typed_pk, "replacement.typedPK")?;
    push_u(&mut out, replacement.principal);
    push_u(&mut out, replacement.purpose_mask);
    push_u(&mut out, replacement.not_before_ms);
    push_u(&mut out, replacement.not_after_ms);
    Ok(out)
}

fn encode_clear(out: &mut Vec<u8>, clear: &crate::identity_v2::Clear) {
    push_d(out, &clear.issuer);
    push_d(out, &clear.target);
    push_u(out, clear.exact_generation);
}

/// Encodes a kind-8 recovery suffix in canonical form.
///
/// The validation rules are exactly those of the identity decoder: row and
/// clear lists are strictly sorted and unique, row dispositions are 1 or 2,
/// list counts fit the wire bound, and a non-empty replacement has a non-empty
/// typed key, principal 1..=3, a nonzero purpose mask within `0x7f`, and
/// `nb < na`. A returned error is suffix-relative: the first byte of
/// `recovery.counter` is offset zero.
pub fn encode_suffix(suffix: &RecoverySuffix) -> Result<Vec<u8>, WireError> {
    let mut out = Vec::new();
    push_u(&mut out, suffix.counter);
    push_k(&mut out, &suffix.current_recovery_policy);
    push_d(&mut out, &suffix.credential_owner);

    push_count(&mut out, suffix.rows.len(), "recovery.rows")?;
    for row in &suffix.rows {
        encode_row(&mut out, row);
    }

    let replacement = match &suffix.replacement {
        Some(replacement) => encode_replacement(replacement)?,
        None => Vec::new(),
    };
    push_b(&mut out, &replacement, "recovery.replacement")?;

    push_count(&mut out, suffix.clears.len(), "recovery.clears")?;
    for clear in &suffix.clears {
        encode_clear(&mut out, clear);
    }
    push_b(&mut out, &suffix.next_notice_pk, "recovery.nextNoticePK")?;

    let mut reader = Reader::new(&out);
    recovery_suffix(&mut reader)?;
    reader.finish()?;
    Ok(out)
}

/// One directed stop edge, from `issuer` to `target`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ClaimEdge {
    /// Issuer lineage of the stop edge.
    pub issuer: [u8; 16],
    /// Target lineage of the stop edge.
    pub target: [u8; 16],
}

impl ClaimEdge {
    fn touches_any(&self, lineages: &BTreeSet<[u8; 16]>) -> bool {
        lineages.contains(&self.issuer) || lineages.contains(&self.target)
    }
}

/// Installed lineage state relevant to recovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LineageInfo {
    /// Current Key_ID of the lineage.
    pub current_key: [u8; 48],
    /// Generation of the stop currently affecting the lineage.
    pub stop_gen: u64,
    /// Whether the lineage is expired.
    pub expired: bool,
    /// Whether the lineage was removed by an earlier lifecycle transaction.
    pub removed: bool,
    /// Whether the lineage completed independent activation. Pending additions
    /// may be revoked by recovery, but must never be restored into authority.
    pub activated: bool,
}

/// A borrowed view of the installed recovery state.
///
/// The maps are borrowed so planning cannot install, remove or alter anything.
/// `stop_edges` is keyed by the directed edge and stores its exact live
/// generation. `used_lineages` is the monotone set of lineage identifiers ever
/// allocated, including identifiers no longer live.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InstalledState<'a> {
    /// Current recovery counter.
    pub counter: u64,
    /// Live and tombstoned lineages known to the installer.
    pub lineages: &'a BTreeMap<[u8; 16], LineageInfo>,
    /// Live directed stop edges and their exact generations.
    pub stop_edges: &'a BTreeMap<ClaimEdge, u64>,
    /// Every lineage identifier ever allocated.
    pub used_lineages: &'a BTreeSet<[u8; 16]>,
    /// Every Key_ID ever installed, including retired credentials.
    pub used_keys: &'a BTreeSet<[u8; 48]>,
}

/// The atomic effect of an accepted recovery transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedeemPlan {
    /// Counter after exactly one checked increment.
    pub new_counter: u64,
    /// Lineages to revoke, in canonical row order.
    pub revoked_lineages: Vec<[u8; 16]>,
    /// Lineages to restore, in canonical row order.
    pub restored_lineages: Vec<[u8; 16]>,
    /// Exactly the stop edges to delete, in canonical clear order.
    pub edges_to_delete: Vec<ClaimEdge>,
    /// Replacement key installation, when the suffix carries one.
    pub replacement_to_install: Option<Replacement>,
}

/// A deterministic recovery-claim refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimError {
    /// The suffix counter does not equal the installed counter.
    CounterMismatch {
        /// Installed counter expected by the planner.
        expected: u64,
        /// Counter carried by the suffix.
        got: u64,
    },
    /// Incrementing the installed counter would wrap.
    CounterOverflow,
    /// A row names no live installed lineage.
    UnknownLineage,
    /// A row's `currentKey` differs from the installed current key.
    StaleKey,
    /// A row's `expectedStopGen` differs from the installed stop generation.
    StaleStopGeneration,
    /// A restore row names an expired lineage.
    RestoreExpired,
    /// A restore row names a lineage that never completed independent approval.
    RestorePending,
    /// The replacement lineage has already been allocated.
    ReplacementLineageUsed,
    /// The replacement lineage belongs to an old removed lineage.
    ReplacementOnRemovedLineage,
    /// A clear names the right edge but not its exact live generation.
    ClearStale {
        /// Edge whose generation is stale.
        edge: ClaimEdge,
    },
    /// A clear names no live stop edge.
    ClearUnknownEdge,
    /// An incident edge of a disposed lineage was not enumerated for clearing.
    ClearIncomplete {
        /// First missing incident edge in deterministic edge order.
        edge: ClaimEdge,
    },
    /// A clear enumerates an edge touching no disposed lineage.
    ClearForeign {
        /// Foreign edge named by the clear.
        edge: ClaimEdge,
    },
}

impl ClaimError {
    /// Stable machine-readable refusal code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::CounterMismatch { .. } => "ERR_RECOVERY_CLAIM_COUNTER_MISMATCH",
            Self::CounterOverflow => "ERR_RECOVERY_CLAIM_COUNTER_OVERFLOW",
            Self::UnknownLineage => "ERR_RECOVERY_CLAIM_UNKNOWN_LINEAGE",
            Self::StaleKey => "ERR_RECOVERY_CLAIM_STALE_KEY",
            Self::StaleStopGeneration => "ERR_RECOVERY_CLAIM_STALE_STOP_GENERATION",
            Self::RestoreExpired => "ERR_RECOVERY_CLAIM_RESTORE_EXPIRED",
            Self::RestorePending => "ERR_RECOVERY_CLAIM_RESTORE_PENDING",
            Self::ReplacementLineageUsed => "ERR_RECOVERY_CLAIM_REPLACEMENT_LINEAGE_USED",
            Self::ReplacementOnRemovedLineage => {
                "ERR_RECOVERY_CLAIM_REPLACEMENT_ON_REMOVED_LINEAGE"
            }
            Self::ClearStale { .. } => "ERR_RECOVERY_CLAIM_CLEAR_STALE",
            Self::ClearUnknownEdge => "ERR_RECOVERY_CLAIM_CLEAR_UNKNOWN_EDGE",
            Self::ClearIncomplete { .. } => "ERR_RECOVERY_CLAIM_CLEAR_INCOMPLETE",
            Self::ClearForeign { .. } => "ERR_RECOVERY_CLAIM_CLEAR_FOREIGN",
        }
    }
}

impl fmt::Display for ClaimError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for ClaimError {}

/// Plans redemption of a decoded recovery suffix without mutating state.
///
/// The suffix must already satisfy the wire grammar enforced by
/// [`encode_suffix`] and the identity decoder. The deterministic check order
/// is:
///
/// 1. counter equality, then checked increment overflow;
/// 2. rows in wire order: unknown or removed lineage, stale current key,
///    stale stop generation, then restore of an expired lineage;
/// 3. replacement freshness: an old removed lineage, then any other lineage
///    already present in the used set or installed map;
/// 4. clears in wire order: unknown edge, stale exact generation, then an
///    edge foreign to every disposed lineage;
/// 5. finally, incident-edge completeness in ascending edge order.
///
/// Rows that revoke and rows that restore are both "disposed" for edge
/// clearing: every live incident edge must be enumerated exactly, and no other
/// edge may be enumerated. Because all validation finishes before a plan is
/// returned, every refusal leaves the input state observationally unchanged.
pub fn plan_redeem(
    state: &InstalledState<'_>,
    suffix: &RecoverySuffix,
) -> Result<RedeemPlan, ClaimError> {
    if suffix.counter != state.counter {
        return Err(ClaimError::CounterMismatch {
            expected: state.counter,
            got: suffix.counter,
        });
    }
    let new_counter = state
        .counter
        .checked_add(1)
        .ok_or(ClaimError::CounterOverflow)?;

    let mut revoked_lineages = Vec::new();
    let mut restored_lineages = Vec::new();
    let mut disposed = BTreeSet::new();
    for row in &suffix.rows {
        let info = match state.lineages.get(&row.lineage) {
            Some(info) if !info.removed => info,
            _ => return Err(ClaimError::UnknownLineage),
        };
        if info.current_key != row.current_key {
            return Err(ClaimError::StaleKey);
        }
        if info.stop_gen != row.expected_stop_gen {
            return Err(ClaimError::StaleStopGeneration);
        }
        if row.disposition == 2 {
            if !info.activated {
                return Err(ClaimError::RestorePending);
            }
            if info.expired {
                return Err(ClaimError::RestoreExpired);
            }
        }
        if row.disposition == 1 {
            revoked_lineages.push(row.lineage);
            disposed.insert(row.lineage);
        } else if row.disposition == 2 {
            restored_lineages.push(row.lineage);
            disposed.insert(row.lineage);
        }
    }

    if let Some(replacement) = &suffix.replacement {
        let removed = state
            .lineages
            .get(&replacement.fresh_lineage)
            .is_some_and(|info| info.removed);
        if removed {
            return Err(ClaimError::ReplacementOnRemovedLineage);
        }
        if state.used_lineages.contains(&replacement.fresh_lineage)
            || state.lineages.contains_key(&replacement.fresh_lineage)
        {
            return Err(ClaimError::ReplacementLineageUsed);
        }
    }

    let mut cleared = BTreeSet::new();
    let mut edges_to_delete = Vec::new();
    for clear in &suffix.clears {
        let edge = ClaimEdge {
            issuer: clear.issuer,
            target: clear.target,
        };
        let installed_generation = state
            .stop_edges
            .get(&edge)
            .ok_or(ClaimError::ClearUnknownEdge)?;
        if *installed_generation != clear.exact_generation {
            return Err(ClaimError::ClearStale { edge });
        }
        if !edge.touches_any(&disposed) {
            return Err(ClaimError::ClearForeign { edge });
        }
        cleared.insert(edge);
        edges_to_delete.push(edge);
    }

    for edge in state.stop_edges.keys() {
        if edge.touches_any(&disposed) && !cleared.contains(edge) {
            return Err(ClaimError::ClearIncomplete { edge: *edge });
        }
    }

    Ok(RedeemPlan {
        new_counter,
        revoked_lineages,
        restored_lineages,
        edges_to_delete,
        replacement_to_install: suffix.replacement.clone(),
    })
}

#[cfg(test)]
mod tests;
