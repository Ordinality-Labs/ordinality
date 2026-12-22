//! `pqvcs/identity/v2`: an identity lifecycle transition (task 1.16).
//!
//! Grammar from `docs/m4/approved-wire-table.md` section 1.16 and design.md
//! "Identity bytes and ownership" / "Recovery transaction". After the signed
//! header come `D(domain) || D(identityLog) || D(account) || D(lineage) ||
//! U(epoch) || U(kind) || U(phase) || U(generation) || B(targetKeyID) ||
//! B(newTypedPK) || U(principalKind) || U(purposes) || U(notAfterMs) ||
//! B(requestID) || B(recoveryNewPK)`, the kind-8 suffix (or a zero list count
//! for every other kind), and the `owning_org_id` byte at cursor `B`: `00`
//! (None) or `01` followed by 16 raw bytes (Some). The cursor is computed,
//! never a constant (strict suspend fixture: `B = 318`).
//!
//! Rules checked here:
//! - closed `kind` 1..8 and `phase` 1..3; suspend, rotate, expire, enroll and
//!   recover are atomic apply (phase 2 only);
//! - a proposal carries no `requestID`; a withdraw names one; a request ID
//!   is a native-width digest;
//! - the new-key group: with no new key, principal, purposes and lifetime are
//!   all 0; with one, principal is 1..3, purposes a nonzero subset of the
//!   closed bitset and `notAfterMs` nonzero; enroll, add and rotate need a
//!   new key unless withdrawn;
//! - `recoveryNewPK` is only set on recover (kind 8);
//! - kind-8 rows, clears and replacement grammar, lists sorted and unique;
//! - the domain and identity log are pinned by the caller (`ScopeMismatch`);
//!   an expected generation, when pinned, refuses a stale one;
//! - the signed header's profile must be enabled (`NotEnabled`).
//!
//! Left to the verifier: proof of possession, signatures, Key_ID
//! recomputation, lineage state and org-binding policy. The decoder is pure.

use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::wire::{Reader, SignedHeader, WireError, WireErrorKind};

/// Exact tag including its NUL (18 bytes).
pub const TAG: &[u8] = b"pqvcs/identity/v2\0";
/// Largest accepted payload (rule W2).
pub const MAX_BYTES: usize = 262_144;
/// All defined purpose bits: land 1, identity 2, review 4, hold 8, policy
/// 16, artifact 32, recovery 64.
pub const PURPOSE_ALL: u64 = 0x7f;

/// Principal kind for a human device key.
pub const PRINCIPAL_HUMAN: u64 = 1;
/// Principal kind for a service key.
pub const PRINCIPAL_SERVICE: u64 = 2;
/// Principal kind for an artifact-signer key.
pub const PRINCIPAL_ARTIFACT_SIGNER: u64 = 3;

/// A typed public key `(algorithm, public bytes)`.
pub type TypedKey = (Vec<u8>, Vec<u8>);

/// Transition kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum IdentityKind {
    /// 1.
    Enroll,
    /// 2.
    Add,
    /// 3.
    Rotate,
    /// 4.
    Suspend,
    /// 5.
    Restore,
    /// 6.
    Revoke,
    /// 7.
    Expire,
    /// 8.
    Recover,
}

impl IdentityKind {
    /// Maps a wire value.
    pub const fn from_u64(value: u64) -> Option<Self> {
        Some(match value {
            1 => Self::Enroll,
            2 => Self::Add,
            3 => Self::Rotate,
            4 => Self::Suspend,
            5 => Self::Restore,
            6 => Self::Revoke,
            7 => Self::Expire,
            8 => Self::Recover,
            _ => return None,
        })
    }

    /// Whether the kind is atomic apply only.
    pub const fn atomic(self) -> bool {
        matches!(
            self,
            Self::Enroll | Self::Rotate | Self::Suspend | Self::Expire | Self::Recover
        )
    }

    /// Whether the kind installs a new key.
    pub const fn needs_new_key(self) -> bool {
        matches!(self, Self::Enroll | Self::Add | Self::Rotate)
    }
}

/// Transition phase.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Phase {
    /// 1.
    Propose,
    /// 2.
    Apply,
    /// 3.
    Withdraw,
}

/// One kind-8 row: `D(lineage) || K(currentKey) || U(expectedStopGen) ||
/// U(disposition)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryRow {
    /// Lineage.
    pub lineage: [u8; 16],
    /// Current key.
    pub current_key: [u8; 48],
    /// Expected stop generation.
    pub expected_stop_gen: u64,
    /// 1 revoke, 2 restore.
    pub disposition: u64,
}

/// Kind-8 replacement key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Replacement {
    /// Fresh lineage.
    pub fresh_lineage: [u8; 16],
    /// Typed public key.
    pub typed_pk: Vec<u8>,
    /// Principal kind.
    pub principal: u64,
    /// Purpose mask.
    pub purpose_mask: u64,
    /// Not before.
    pub not_before_ms: u64,
    /// Not after.
    pub not_after_ms: u64,
}

/// One kind-8 clear: `D(issuer) || D(target) || U(exactGeneration)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Clear {
    /// Issuer.
    pub issuer: [u8; 16],
    /// Target.
    pub target: [u8; 16],
    /// Exact generation.
    pub exact_generation: u64,
}

/// The kind-8 recovery suffix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoverySuffix {
    /// Counter.
    pub counter: u64,
    /// Current recovery policy digest.
    pub current_recovery_policy: [u8; 48],
    /// Credential owner.
    pub credential_owner: [u8; 16],
    /// Rows.
    pub rows: Vec<RecoveryRow>,
    /// Replacement, if any.
    pub replacement: Option<Replacement>,
    /// Clears.
    pub clears: Vec<Clear>,
    /// Next notice key.
    pub next_notice_pk: Vec<u8>,
}

/// The caller's pins.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdentityPin {
    /// Authority domain.
    pub domain: [u8; 16],
    /// Identity log.
    pub identity_log: [u8; 16],
    /// Expected generation for the lineage at the request prefix, if known.
    pub expected_generation: Option<u64>,
}

/// A decoded transition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityV2 {
    /// Signed header.
    pub header: SignedHeader,
    /// Domain.
    pub domain: [u8; 16],
    /// Identity log.
    pub identity_log: [u8; 16],
    /// Account.
    pub account: [u8; 16],
    /// Lineage.
    pub lineage: [u8; 16],
    /// Epoch.
    pub epoch: u64,
    /// Kind.
    pub kind: IdentityKind,
    /// Phase.
    pub phase: Phase,
    /// Generation.
    pub generation: u64,
    /// Target Key_ID.
    pub target_key_id: [u8; 48],
    /// New key `(algorithm, public)`, if any.
    pub new_typed_pk: Option<TypedKey>,
    /// 1 Human, 2 Service, 3 ArtifactSigner; 0 with no new key.
    pub principal_kind: u64,
    /// Purpose bitset; 0 with no new key.
    pub purposes: u64,
    /// Lifetime end; 0 with no new key.
    pub not_after_ms: u64,
    /// Proposal payload ID, or empty.
    pub request_id: Vec<u8>,
    /// New recovery key, or empty.
    pub recovery_new_pk: Vec<u8>,
    /// Kind-8 suffix.
    pub recovery: Option<RecoverySuffix>,
    /// Owning org.
    pub owning_org_id: Option<[u8; 16]>,
    /// The computed cursor `B` of the org byte.
    pub org_offset: usize,
}

fn invalid(r: &Reader<'_>, field: &'static str) -> WireError {
    r.bad(WireErrorKind::InvalidValue, field)
}

fn typed_pk(r: &mut Reader<'_>, field: &'static str) -> Result<Option<TypedKey>, WireError> {
    let bytes = r.b(field)?;
    if bytes.is_empty() {
        return Ok(None);
    }
    let mut n = Reader::nested(bytes, r.last_content());
    let alg = n.b("typedPK.alg")?;
    if alg.is_empty() {
        return Err(n.bad(WireErrorKind::InvalidValue, "typedPK.alg"));
    }
    let alg = alg.to_vec();
    let public = n.b("typedPK.public")?;
    if public.is_empty() {
        return Err(n.bad(WireErrorKind::InvalidValue, "typedPK.public"));
    }
    let public = public.to_vec();
    n.finish()?;
    Ok(Some((alg, public)))
}

/// Decodes a transition payload.
pub fn decode(
    bytes: &[u8],
    enabled: &ProfileSet,
    pin: &IdentityPin,
) -> Result<IdentityV2, WireError> {
    if bytes.len() > MAX_BYTES {
        return Err(Reader::err_at(WireErrorKind::Malformed, "payload", 0));
    }
    let mut r = Reader::new(bytes);
    r.tag(TAG)?;
    let header = r.signed_header(enabled)?;
    let domain = r.d("domain")?;
    if domain != pin.domain {
        return Err(r.bad(WireErrorKind::ScopeMismatch, "domain"));
    }
    let identity_log = r.d("identityLog")?;
    if identity_log != pin.identity_log {
        return Err(r.bad(WireErrorKind::ScopeMismatch, "identityLog"));
    }
    let account = r.d("account")?;
    let lineage = r.d("lineage")?;
    let epoch = r.u("epoch")?;
    let kind = r.u("kind")?;
    let kind = IdentityKind::from_u64(kind).ok_or_else(|| invalid(&r, "kind"))?;
    let phase = match r.u("phase")? {
        1 if !kind.atomic() => Phase::Propose,
        2 => Phase::Apply,
        3 if !kind.atomic() => Phase::Withdraw,
        _ => return Err(invalid(&r, "phase")),
    };
    let generation = r.u("generation")?;
    if pin
        .expected_generation
        .is_some_and(|want| want != generation)
    {
        return Err(invalid(&r, "generation"));
    }
    let target_key_id = r.k("targetKeyID")?;
    let new_typed_pk = typed_pk(&mut r, "newTypedPK")?;
    let new_key_at = r.last_content();
    if kind.needs_new_key() && phase != Phase::Withdraw && new_typed_pk.is_none() {
        return Err(Reader::err_at(
            WireErrorKind::InvalidValue,
            "newTypedPK",
            new_key_at,
        ));
    }
    let has_key = new_typed_pk.is_some();
    let principal_kind = r.u("principalKind")?;
    if (has_key && !(1..=3).contains(&principal_kind)) || (!has_key && principal_kind != 0) {
        return Err(invalid(&r, "principalKind"));
    }
    let purposes = r.u("purposes")?;
    if (has_key && (purposes == 0 || purposes & !PURPOSE_ALL != 0)) || (!has_key && purposes != 0) {
        return Err(invalid(&r, "purposes"));
    }
    let not_after_ms = r.u("notAfterMs")?;
    if has_key == (not_after_ms == 0) {
        return Err(invalid(&r, "notAfterMs"));
    }
    let request = r.b("requestID")?;
    let request_ok = match phase {
        Phase::Propose => request.is_empty(),
        Phase::Apply => request.is_empty() || request.len() == 48 || request.len() == 64,
        Phase::Withdraw => request.len() == 48 || request.len() == 64,
    };
    if !request_ok {
        return Err(invalid(&r, "requestID"));
    }
    let request_id = request.to_vec();
    let recovery_new = r.b("recoveryNewPK")?;
    if !recovery_new.is_empty() && kind != IdentityKind::Recover {
        return Err(invalid(&r, "recoveryNewPK"));
    }
    let recovery_new_pk = recovery_new.to_vec();
    let recovery = if kind == IdentityKind::Recover {
        Some(recovery_suffix(&mut r)?)
    } else {
        if r.n("suffix")? != 0 {
            return Err(invalid(&r, "suffix"));
        }
        None
    };
    let org_offset = r.pos();
    let owning_org_id = match r.fixed_raw(1, "owningOrgID")?.first() {
        Some(0) => None,
        Some(1) => {
            let mut org = [0u8; 16];
            org.copy_from_slice(r.fixed_raw(16, "owningOrgID")?);
            Some(org)
        }
        _ => {
            return Err(Reader::err_at(
                WireErrorKind::InvalidValue,
                "owningOrgID",
                org_offset,
            ));
        }
    };
    r.finish()?;
    Ok(IdentityV2 {
        header,
        domain,
        identity_log,
        account,
        lineage,
        epoch,
        kind,
        phase,
        generation,
        target_key_id,
        new_typed_pk,
        principal_kind,
        purposes,
        not_after_ms,
        request_id,
        recovery_new_pk,
        recovery,
        owning_org_id,
        org_offset,
    })
}

pub(crate) fn recovery_suffix(r: &mut Reader<'_>) -> Result<RecoverySuffix, WireError> {
    let counter = r.u("recovery.counter")?;
    let current_recovery_policy = r.k("recovery.currentRecoveryPolicy")?;
    let credential_owner = r.d("recovery.credentialOwner")?;
    let count = r.count(88, "recovery.rows")?;
    let mut rows: Vec<RecoveryRow> = Vec::with_capacity(count);
    let mut prev_row: Option<&[u8]> = None;
    for _ in 0..count {
        let start = r.pos();
        let row_at = start.saturating_add(4);
        let lineage = r.d("recovery.row.lineage")?;
        let current_key = r.k("recovery.row.currentKey")?;
        let expected_stop_gen = r.u("recovery.row.expectedStopGen")?;
        let disposition = r.u("recovery.row.disposition")?;
        if disposition != 1 && disposition != 2 {
            return Err(invalid(r, "recovery.row.disposition"));
        }
        let encoded = r.slice_from(start);
        if prev_row.is_some_and(|prev| prev >= encoded) {
            return Err(Reader::err_at(
                WireErrorKind::InvalidValue,
                "recovery.rows",
                row_at,
            ));
        }
        prev_row = Some(encoded);
        rows.push(RecoveryRow {
            lineage,
            current_key,
            expected_stop_gen,
            disposition,
        });
    }
    let replacement_bytes = r.b("recovery.replacement")?;
    let replacement = if replacement_bytes.is_empty() {
        None
    } else {
        let mut n = Reader::nested(replacement_bytes, r.last_content());
        let fresh_lineage = n.d("replacement.freshLineage")?;
        let typed_pk = n.b("replacement.typedPK")?;
        if typed_pk.is_empty() {
            return Err(n.bad(WireErrorKind::InvalidValue, "replacement.typedPK"));
        }
        let typed_pk = typed_pk.to_vec();
        let principal = n.u("replacement.principal")?;
        if !(1..=3).contains(&principal) {
            return Err(n.bad(WireErrorKind::InvalidValue, "replacement.principal"));
        }
        let purpose_mask = n.u("replacement.purposeMask")?;
        if purpose_mask == 0 || purpose_mask & !PURPOSE_ALL != 0 {
            return Err(n.bad(WireErrorKind::InvalidValue, "replacement.purposeMask"));
        }
        let not_before_ms = n.u("replacement.nb")?;
        let not_after_ms = n.u("replacement.na")?;
        if not_before_ms >= not_after_ms {
            return Err(n.bad(WireErrorKind::InvalidValue, "replacement.na"));
        }
        n.finish()?;
        Some(Replacement {
            fresh_lineage,
            typed_pk,
            principal,
            purpose_mask,
            not_before_ms,
            not_after_ms,
        })
    };
    let count = r.count(48, "recovery.clears")?;
    let mut clears: Vec<Clear> = Vec::with_capacity(count);
    let mut prev_clear: Option<&[u8]> = None;
    for _ in 0..count {
        let start = r.pos();
        let clear_at = start.saturating_add(4);
        let issuer = r.d("recovery.clear.issuer")?;
        let target = r.d("recovery.clear.target")?;
        let exact_generation = r.u("recovery.clear.exactGeneration")?;
        let encoded = r.slice_from(start);
        if prev_clear.is_some_and(|prev| prev >= encoded) {
            return Err(Reader::err_at(
                WireErrorKind::InvalidValue,
                "recovery.clears",
                clear_at,
            ));
        }
        prev_clear = Some(encoded);
        clears.push(Clear {
            issuer,
            target,
            exact_generation,
        });
    }
    let next_notice_pk = r.b("recovery.nextNoticePK")?.to_vec();
    Ok(RecoverySuffix {
        counter,
        current_recovery_policy,
        credential_owner,
        rows,
        replacement,
        clears,
        next_notice_pk,
    })
}

#[cfg(test)]
mod tests;
