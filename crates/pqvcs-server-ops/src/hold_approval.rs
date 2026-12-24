//! `holdapproval/v1` (task 1.30): one account's vote on a hold.
//!
//! ```text
//! tag(holdapproval/v1) + SH + CTX + ID(subject) + U(generation) + D(account) + U(vote)
//! ```
//!
//! Vote 1 approve, 2 veto, 3 withdraw the account's own existing vote. Signed
//! by a current, eligible human key (role 1) that is never the proposer, the
//! subject's account or a relevant delegator. An agent, service or artifact
//! signer is never admitted. One current vote per account per generation: a
//! vote for another generation than the open one fails
//! ([`HoldApproval::check_generation`]). A veto or expiry cancels the hold. A
//! hold approval is never a legal-hold release.
//!
//! Wire table row 1.30; design.md "Core dictionary" and "Worked hold and vote
//! delta". With the strict profile, SHA-384 identifiers and an empty repo scope
//! the field offsets are `0,22,118,206,268,276,296` and the record ends at 304.
//! Assumption (the table names no label): an ineligible voter account is
//! `NotEnabled` at its first content byte.

use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::rec_codec::{
    check_record_size, put_b, put_id, put_u64, Ctx, Reader, RecordError, RecordErrorKind,
    SignedHeader, TypedId,
};

/// The exact tag, including the terminal NUL (22 bytes).
pub const TAG: &[u8] = b"pqvcs/holdapproval/v1\0";

/// What kind of key signed the vote. Only a human device key may vote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignerClass {
    /// An enrolled human device (role 1).
    HumanDevice,
    /// A delegated agent.
    Agent,
    /// A service account.
    Service,
    /// An artifact signer.
    ArtifactSigner,
}

/// A vote.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Vote {
    /// Approve the hold subject.
    Approve = 1,
    /// Veto, which cancels the hold.
    Veto = 2,
    /// Withdraw this account's own existing vote.
    Withdraw = 3,
}

/// A decoded `holdapproval/v1` payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HoldApproval {
    /// Signed header of the voter's key.
    pub header: SignedHeader,
    /// Scope of the vote.
    pub ctx: Ctx,
    /// `holdsubject/v1` payload ID.
    pub subject: TypedId,
    /// Hold generation the vote is for.
    pub generation: u64,
    /// Voting account.
    pub account: [u8; 16],
    /// The vote.
    pub vote: Vote,
}

impl HoldApproval {
    /// Decodes exactly one payload.
    pub fn decode(input: &[u8]) -> Result<Self, RecordError> {
        check_record_size(input)?;
        let mut r = Reader::new(input);
        r.tag(TAG)?;
        let header = r.signed_header()?;
        let ctx = r.ctx()?;
        let subject = r.id()?;
        let generation = r.u64()?;
        let account = r.d()?;
        let vote = match r.u64_range(1, 3)? {
            1 => Vote::Approve,
            2 => Vote::Veto,
            _ => Vote::Withdraw,
        };
        r.finish()?;
        Ok(Self {
            header,
            ctx,
            subject,
            generation,
            account,
            vote,
        })
    }

    fn account_at(&self) -> Result<usize, RecordError> {
        let mut out = Vec::from(TAG);
        self.header.encode(&mut out)?;
        self.ctx.encode(&mut out)?;
        put_id(&mut out, &self.subject)?;
        put_u64(&mut out, self.generation);
        Ok(out.len().saturating_add(4))
    }

    /// Canonical bytes; `encode(decode(b)) == b` for every accepted input.
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        let mut out = Vec::from(TAG);
        self.header.encode(&mut out)?;
        self.ctx.encode(&mut out)?;
        put_id(&mut out, &self.subject)?;
        put_u64(&mut out, self.generation);
        put_b(&mut out, &self.account)?;
        put_u64(&mut out, self.vote as u64);
        Ok(out)
    }

    /// Admission: the signer's profile must be active and the signer must be a
    /// human device key. An agent, service or artifact signer is never admitted.
    pub fn admit(&self, active: &ProfileSet, signer: SignerClass) -> Result<(), RecordError> {
        self.header.admit(active)?;
        match signer {
            SignerClass::HumanDevice => Ok(()),
            _ => Err(RecordError::new(RecordErrorKind::NotEnabled, 0)),
        }
    }

    /// A vote counts only for the open generation. Any other generation is
    /// `InvalidValue` at the last byte of the generation field.
    pub fn check_generation(&self, open: u64) -> Result<(), RecordError> {
        if self.generation == open {
            return Ok(());
        }
        let at = self.account_at()?.saturating_sub(4).saturating_sub(1);
        Err(RecordError::new(RecordErrorKind::InvalidValue, at))
    }

    /// The voter must not be the proposer, the subject's account or a relevant
    /// delegator (`excluded`); one of those is `NotEnabled` at the account.
    pub fn check_eligible(&self, excluded: &[[u8; 16]]) -> Result<(), RecordError> {
        if excluded.contains(&self.account) {
            return Err(RecordError::new(
                RecordErrorKind::NotEnabled,
                self.account_at()?,
            ));
        }
        Ok(())
    }
}
