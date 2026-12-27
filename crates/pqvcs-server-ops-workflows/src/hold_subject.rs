//! `holdsubject/v1` (task 1.29): the server-generated subject of a hold.
//!
//! ```text
//! tag(holdsubject/v1) + CTX + D(request) + ID(candidate) + ID(main) + ID(resultTree)
//!   + ID(policy) + U(generation) + U(reason) + U(deadlineMs) + L(ID(evidence))
//! ```
//!
//! Reason is 1 to 11 as in `policyreceipt/v1` (0, normal, is not a hold).
//! The subject is generated and unsigned: it has no signed header, it is never
//! a direct user vote, and a client-supplied subject is refused by
//! [`HoldSubject::admit`]. It binds the evaluated signed candidate. If the
//! candidate or generation changes the subject is no longer current
//! ([`HoldSubject::check_current`]): a new request is needed and old votes are
//! not reused.
//!
//! Wire table row 1.29; design.md "Core dictionary" and "Worked hold and vote
//! delta". With SHA-384 identifiers, an empty repo scope and an empty evidence
//! list the field offsets are `0,21,109,129,191,253,315,377,385,393,401` and
//! the record ends at 405.

use pqvcs_server_foundation::rec_codec::{
    check_record_size, put_b, put_id, put_id_list, put_u64, Ctx, Reader, RecordError,
    RecordErrorKind, TypedId,
};
use pqvcs_server_ops_core::policy_receipt::Provenance;

/// The exact tag, including the terminal NUL (21 bytes).
pub const TAG: &[u8] = b"pqvcs/holdsubject/v1\0";

/// A decoded `holdsubject/v1` payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HoldSubject {
    /// Scope of the hold.
    pub ctx: Ctx,
    /// Request the hold belongs to.
    pub request: [u8; 16],
    /// Signed candidate preimage ID, required even for a held candidate.
    pub candidate: TypedId,
    /// Main at evaluation.
    pub main: TypedId,
    /// Result tree evaluated.
    pub result_tree: TypedId,
    /// Policy in force.
    pub policy: TypedId,
    /// Hold generation.
    pub generation: u64,
    /// 1 to 11, why the hold opened.
    pub reason: u64,
    /// Deadline in milliseconds.
    pub deadline_ms: u64,
    /// Evidence IDs, sorted and unique.
    pub evidence: Vec<TypedId>,
}

impl HoldSubject {
    /// Decodes exactly one payload.
    pub fn decode(input: &[u8]) -> Result<Self, RecordError> {
        check_record_size(input)?;
        let mut r = Reader::new(input);
        r.tag(TAG)?;
        let ctx = r.ctx()?;
        let request = r.d()?;
        let candidate = r.id()?;
        let main = r.id()?;
        let result_tree = r.id()?;
        let policy = r.id()?;
        let generation = r.u64()?;
        let reason = r.u64_range(1, 11)?;
        let deadline_ms = r.u64()?;
        let evidence = r.id_list(false)?;
        r.finish()?;
        Ok(Self {
            ctx,
            request,
            candidate,
            main,
            result_tree,
            policy,
            generation,
            reason,
            deadline_ms,
            evidence,
        })
    }

    fn prefix_len(&self) -> Result<usize, RecordError> {
        let mut out = Vec::from(TAG);
        self.ctx.encode(&mut out)?;
        put_b(&mut out, &self.request)?;
        Ok(out.len())
    }

    /// Canonical bytes; `encode(decode(b)) == b` for every accepted input.
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        let mut out = Vec::from(TAG);
        self.ctx.encode(&mut out)?;
        put_b(&mut out, &self.request)?;
        put_id(&mut out, &self.candidate)?;
        put_id(&mut out, &self.main)?;
        put_id(&mut out, &self.result_tree)?;
        put_id(&mut out, &self.policy)?;
        put_u64(&mut out, self.generation);
        put_u64(&mut out, self.reason);
        put_u64(&mut out, self.deadline_ms);
        put_id_list(&mut out, &self.evidence)?;
        Ok(out)
    }

    /// Admission: only a server-generated subject is admitted.
    pub fn admit(&self, provenance: Provenance) -> Result<(), RecordError> {
        match provenance {
            Provenance::Generated => Ok(()),
            Provenance::ClientSupplied => Err(RecordError::client_supplied()),
        }
    }

    /// The subject is valid only for the candidate and generation it was built
    /// for. A changed candidate is `ScopeMismatch` at the candidate's first
    /// content byte; a changed generation is `ScopeMismatch` at the last byte
    /// of the generation.
    pub fn check_current(&self, candidate: &TypedId, generation: u64) -> Result<(), RecordError> {
        let candidate_at = self.prefix_len()?;
        if self.candidate != *candidate {
            return Err(RecordError::new(
                RecordErrorKind::ScopeMismatch,
                candidate_at.saturating_add(4),
            ));
        }
        if self.generation != generation {
            let mut out = Vec::new();
            for id in [&self.candidate, &self.main, &self.result_tree, &self.policy] {
                put_id(&mut out, id)?;
            }
            let at = candidate_at.saturating_add(out.len()).saturating_add(7);
            return Err(RecordError::new(RecordErrorKind::ScopeMismatch, at));
        }
        Ok(())
    }
}
