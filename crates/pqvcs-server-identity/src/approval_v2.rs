//! `pqvcs/approval/v2`: an identity approval logged before its target
//! (task 1.17).
//!
//! Grammar from `docs/m4/approved-wire-table.md` section 1.17: after the
//! signed header come `D(domain) || D(identityLog) || D(account) ||
//! K(approver) || U(epoch) || ID(proposal) || U(generation) || U(role) ||
//! U(decision)`. Role is 1 OrgAdmin, 2 AccountDevice, 3 Recovery, 4 Notice;
//! decision is 1 approve, 2 cancel, 3 delivered, 4 owner-release.
//!
//! The record is an identity approval carried only on the identity log
//! (IdentityCommitted -> I). Offered on any other carrier, such as a repo
//! review, it is `NotEnabled` at offset 0 before any field is read.
//!
//! Replay across targets is refused by pinning: the caller names the domain,
//! identity log, the target account and proposal, the expected generation and
//! the authorizers enrolled for that account with their roles. A different
//! account or proposal is `ScopeMismatch`; a stale generation is
//! `InvalidValue`; an approver not enrolled for this account is
//! `ScopeMismatch` at the approver, and one enrolled under another role is
//! `ScopeMismatch` at the role. A Notice credential never votes: it may only
//! report delivery or an owner release, and only a Notice credential may do
//! either (`InvalidValue` at the decision).
//!
//! The signed header's profile must be enabled (`NotEnabled`). Signatures
//! and counting only prior logged approvals are verifier work. Pure decoder.

use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::wire::{Reader, SignedHeader, WireError, WireErrorKind};

/// Exact tag including its NUL (18 bytes).
pub const TAG: &[u8] = b"pqvcs/approval/v2\0";
/// Largest accepted payload (rule W2).
pub const MAX_BYTES: usize = 262_144;

/// Where the bytes were offered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalCarrier {
    /// An IdentityCommitted entry on the identity log (the only admitted one).
    IdentityLog,
    /// A repo review or any other repo-log subject.
    RepoReview,
}

/// Approver role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ApprovalRole {
    /// 1.
    OrgAdmin,
    /// 2.
    AccountDevice,
    /// 3.
    Recovery,
    /// 4.
    Notice,
}

impl ApprovalRole {
    /// Maps a wire value.
    pub const fn from_u64(value: u64) -> Option<Self> {
        match value {
            1 => Some(Self::OrgAdmin),
            2 => Some(Self::AccountDevice),
            3 => Some(Self::Recovery),
            4 => Some(Self::Notice),
            _ => None,
        }
    }
}

/// Decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Decision {
    /// 1.
    Approve,
    /// 2.
    Cancel,
    /// 3: a Notice receipt.
    Delivered,
    /// 4: release by the independently enrolled owner notice credential.
    OwnerRelease,
}

impl Decision {
    /// Maps a wire value.
    pub const fn from_u64(value: u64) -> Option<Self> {
        match value {
            1 => Some(Self::Approve),
            2 => Some(Self::Cancel),
            3 => Some(Self::Delivered),
            4 => Some(Self::OwnerRelease),
            _ => None,
        }
    }

    /// Whether this decision is a vote (approve or cancel).
    pub const fn is_vote(self) -> bool {
        matches!(self, Self::Approve | Self::Cancel)
    }
}

/// The target and authorizers the approval must match.
#[derive(Debug, Clone, Copy)]
pub struct ApprovalPin<'a> {
    /// Authority domain.
    pub domain: [u8; 16],
    /// Identity log.
    pub identity_log: [u8; 16],
    /// Target account.
    pub account: [u8; 16],
    /// Target proposal `ID` as `(algorithm, digest)`.
    pub proposal: (&'a [u8], &'a [u8]),
    /// Expected generation at the request prefix.
    pub generation: u64,
    /// Authorizers enrolled for this account: `(Key_ID, role)`.
    pub authorizers: &'a [([u8; 48], ApprovalRole)],
}

/// A decoded approval.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalV2 {
    /// Signed header.
    pub header: SignedHeader,
    /// Domain.
    pub domain: [u8; 16],
    /// Identity log.
    pub identity_log: [u8; 16],
    /// Account.
    pub account: [u8; 16],
    /// Approver Key_ID.
    pub approver: [u8; 48],
    /// Epoch.
    pub epoch: u64,
    /// Proposal `ID`.
    pub proposal: (Vec<u8>, Vec<u8>),
    /// Generation.
    pub generation: u64,
    /// Role.
    pub role: ApprovalRole,
    /// Decision.
    pub decision: Decision,
}

fn scope(r: &Reader<'_>, field: &'static str) -> WireError {
    r.bad(WireErrorKind::ScopeMismatch, field)
}

fn invalid(r: &Reader<'_>, field: &'static str) -> WireError {
    r.bad(WireErrorKind::InvalidValue, field)
}

/// Decodes an approval offered on `carrier` for the pinned target.
pub fn decode(
    bytes: &[u8],
    carrier: ApprovalCarrier,
    enabled: &ProfileSet,
    pin: &ApprovalPin<'_>,
) -> Result<ApprovalV2, WireError> {
    if carrier != ApprovalCarrier::IdentityLog {
        return Err(Reader::err_at(WireErrorKind::NotEnabled, "carrier", 0));
    }
    if bytes.len() > MAX_BYTES {
        return Err(Reader::err_at(WireErrorKind::Malformed, "payload", 0));
    }
    let mut r = Reader::new(bytes);
    r.tag(TAG)?;
    let header = r.signed_header(enabled)?;
    let domain = r.d("domain")?;
    if domain != pin.domain {
        return Err(scope(&r, "domain"));
    }
    let identity_log = r.d("identityLog")?;
    if identity_log != pin.identity_log {
        return Err(scope(&r, "identityLog"));
    }
    let account = r.d("account")?;
    if account != pin.account {
        return Err(scope(&r, "account"));
    }
    let approver = r.k("approver")?;
    let enrolled_role = pin
        .authorizers
        .iter()
        .find(|(key, _)| *key == approver)
        .map(|(_, role)| *role)
        .ok_or_else(|| scope(&r, "approver"))?;
    let epoch = r.u("epoch")?;
    let proposal_at = r.pos().saturating_add(4);
    let proposal = r.id("proposal")?;
    if proposal.0 != pin.proposal.0 || proposal.1 != pin.proposal.1 {
        return Err(Reader::err_at(
            WireErrorKind::ScopeMismatch,
            "proposal",
            proposal_at,
        ));
    }
    let generation = r.u("generation")?;
    if generation != pin.generation {
        return Err(invalid(&r, "generation"));
    }
    let role = r.u("role")?;
    let role = ApprovalRole::from_u64(role).ok_or_else(|| invalid(&r, "role"))?;
    if role != enrolled_role {
        return Err(scope(&r, "role"));
    }
    let decision = r.u("decision")?;
    let decision = Decision::from_u64(decision).ok_or_else(|| invalid(&r, "decision"))?;
    if decision.is_vote() == (role == ApprovalRole::Notice) {
        return Err(invalid(&r, "decision"));
    }
    r.finish()?;
    Ok(ApprovalV2 {
        header,
        domain,
        identity_log,
        account,
        approver,
        epoch,
        proposal,
        generation,
        role,
        decision,
    })
}
