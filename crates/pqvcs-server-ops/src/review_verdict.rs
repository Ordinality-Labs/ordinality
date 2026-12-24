//! `review-verdict/v1` (task 1.32): a human reviewer's verdict on a candidate.
//!
//! ```text
//! tag(review-verdict/v1) + SH + CTX + ID(candidate) + U(generation) + D(account)
//!   + U(verdict) + U(carry) + U(involvement) + U(expiresMs)
//! ```
//!
//! Verdict 1 approve, 2 veto, 3 withdraw. Carry 1 `EXACT` (only this exact
//! candidate), 2 `NO_CODE_CHANGE`, 3 `TRIVIAL_REBASE` (off by default).
//! Involvement 0 none, 1 touched the content, 2 is the delegator. `expiresMs`
//! is at most the signing time plus 14 days (decision D-04).
//!
//! Only a human device key may sign a verdict: an agent, service or artifact
//! signer is never a vote. A verdict counts only for the exact subject and the
//! open generation, and a carried verdict only for a candidate related to the
//! reviewed one as far as `carry` allows. Under a team policy any involvement is
//! refused. Whether a solo policy may lower assurance is a policy decision, not
//! a codec rule.
//!
//! Status `companion-gated` (wire table row 1.32, decision DW-04, requirement
//! 10.5): the codec encodes and decodes, and [`ReviewVerdict::admit`] refuses
//! until the signed capability manifest enables it. shortcut: no manifest exists
//! in the core yet, so callers pass `capability_enabled = false`. The grammar is
//! the worker's own and needs independent review (K06) before it is enabled.

use crate::hold_approval::SignerClass;
use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::rec_codec::{
    check_record_size, put_b, put_id, put_u64, Ctx, Reader, RecordError, RecordErrorKind,
    SignedHeader, TypedId,
};

/// The exact tag, including the terminal NUL (24 bytes).
pub const TAG: &[u8] = b"pqvcs/review-verdict/v1\0";
/// Longest allowed verdict lifetime: 14 days in milliseconds.
pub const MAX_LIFETIME_MS: u64 = 1_209_600_000;

/// What the reviewer decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Verdict {
    /// Approve the exact subject.
    Approve = 1,
    /// Veto, which blocks the candidate.
    Veto = 2,
    /// Withdraw this reviewer's own verdict.
    Withdraw = 3,
}

/// How far a verdict carries to a changed candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Carry {
    /// Only the exact reviewed candidate.
    Exact = 1,
    /// A candidate with no code change.
    NoCodeChange = 2,
    /// A trivial rebase (off by default).
    TrivialRebase = 3,
}

/// How the current candidate relates to the reviewed one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Relation {
    /// The same candidate.
    Exact,
    /// Same code, other metadata.
    NoCodeChange,
    /// A trivial rebase of the same change.
    TrivialRebase,
    /// Anything else.
    Changed,
}

/// Everything admission looks at besides the bytes.
#[derive(Debug, Clone, Copy)]
pub struct ReviewContext<'a> {
    /// Profiles the log accepts.
    pub active: &'a ProfileSet,
    /// What kind of key signed.
    pub signer: SignerClass,
    /// Whether the companion capability is enabled.
    pub capability_enabled: bool,
    /// Whether `TRIVIAL_REBASE` carry is enabled.
    pub trivial_rebase_enabled: bool,
    /// Whether the policy is a team policy (involvement is refused).
    pub team_policy: bool,
}

/// A decoded `review-verdict/v1` payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReviewVerdict {
    /// Signed header of the reviewer's key.
    pub header: SignedHeader,
    /// Scope.
    pub ctx: Ctx,
    /// Exact subject payload ID.
    pub candidate: TypedId,
    /// Generation reviewed.
    pub generation: u64,
    /// Reviewing account.
    pub account: [u8; 16],
    /// The verdict.
    pub verdict: Verdict,
    /// How far it carries.
    pub carry: Carry,
    /// 0 none, 1 touched the content, 2 is the delegator.
    pub involvement: u64,
    /// Expiry in milliseconds.
    pub expires_ms: u64,
}

impl ReviewVerdict {
    /// Decodes exactly one payload.
    pub fn decode(input: &[u8]) -> Result<Self, RecordError> {
        check_record_size(input)?;
        let mut r = Reader::new(input);
        r.tag(TAG)?;
        let header = r.signed_header()?;
        let ctx = r.ctx()?;
        let candidate = r.id()?;
        let generation = r.u64()?;
        let account = r.d()?;
        let verdict = match r.u64_range(1, 3)? {
            1 => Verdict::Approve,
            2 => Verdict::Veto,
            _ => Verdict::Withdraw,
        };
        let carry = match r.u64_range(1, 3)? {
            1 => Carry::Exact,
            2 => Carry::NoCodeChange,
            _ => Carry::TrivialRebase,
        };
        let involvement = r.u64_range(0, 2)?;
        let expires_ms = r.u64()?;
        r.finish()?;
        Ok(Self {
            header,
            ctx,
            candidate,
            generation,
            account,
            verdict,
            carry,
            involvement,
            expires_ms,
        })
    }

    /// Offset of the first byte of the generation field.
    fn generation_at(&self) -> Result<usize, RecordError> {
        let mut out = Vec::from(TAG);
        self.header.encode(&mut out)?;
        self.ctx.encode(&mut out)?;
        put_id(&mut out, &self.candidate)?;
        Ok(out.len())
    }

    /// Canonical bytes; `encode(decode(b)) == b` for every accepted input.
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        let mut out = Vec::from(TAG);
        self.header.encode(&mut out)?;
        self.ctx.encode(&mut out)?;
        put_id(&mut out, &self.candidate)?;
        put_u64(&mut out, self.generation);
        put_b(&mut out, &self.account)?;
        put_u64(&mut out, self.verdict as u64);
        put_u64(&mut out, self.carry as u64);
        put_u64(&mut out, self.involvement);
        put_u64(&mut out, self.expires_ms);
        Ok(out)
    }

    /// Admission. Refused while the capability is off; for a profile that is not
    /// active; for an agent, service or artifact signer; for `TRIVIAL_REBASE`
    /// while it is off; and for any involvement under a team policy. Errors name
    /// the decisive byte (offset 0 for the capability and signer class).
    pub fn admit(&self, cx: &ReviewContext<'_>) -> Result<(), RecordError> {
        if !cx.capability_enabled {
            return Err(RecordError::companion_gated());
        }
        self.header.admit(cx.active)?;
        if cx.signer != SignerClass::HumanDevice {
            return Err(RecordError::new(RecordErrorKind::NotEnabled, 0));
        }
        let gen_at = self.generation_at()?;
        let carry_last = gen_at.saturating_add(8 + 20 + 8 + 7);
        if self.carry == Carry::TrivialRebase && !cx.trivial_rebase_enabled {
            return Err(RecordError::new(RecordErrorKind::NotEnabled, carry_last));
        }
        if self.involvement != 0 && cx.team_policy {
            return Err(RecordError::new(
                RecordErrorKind::NotEnabled,
                carry_last.saturating_add(8),
            ));
        }
        Ok(())
    }

    /// `expiresMs` may be at most the signing time plus 14 days; beyond that is
    /// `InvalidValue` at the last byte of the field.
    pub fn check_expiry(&self, signed_at_ms: u64) -> Result<(), RecordError> {
        let limit = signed_at_ms.saturating_add(MAX_LIFETIME_MS);
        if self.expires_ms <= limit {
            return Ok(());
        }
        let at = self.generation_at()?.saturating_add(8 + 20 + 8 + 8 + 8 + 7);
        Err(RecordError::new(RecordErrorKind::InvalidValue, at))
    }

    /// The verdict counts only for the open generation (`ScopeMismatch` at the
    /// last byte of the generation) and only when the current candidate relates
    /// to the reviewed one as far as `carry` allows (`ScopeMismatch` at the last
    /// byte of `carry`). A `Changed` candidate is never covered.
    pub fn check_binding(
        &self,
        open_generation: u64,
        relation: Relation,
    ) -> Result<(), RecordError> {
        let gen_at = self.generation_at()?;
        if self.generation != open_generation {
            return Err(RecordError::new(
                RecordErrorKind::ScopeMismatch,
                gen_at.saturating_add(7),
            ));
        }
        let needed = match relation {
            Relation::Exact => 1,
            Relation::NoCodeChange => 2,
            Relation::TrivialRebase => 3,
            Relation::Changed => u64::MAX,
        };
        if (self.carry as u64) < needed {
            return Err(RecordError::new(
                RecordErrorKind::ScopeMismatch,
                gen_at.saturating_add(8 + 20 + 8 + 7),
            ));
        }
        Ok(())
    }
}
