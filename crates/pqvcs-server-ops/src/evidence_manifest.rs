//! `evidencemanifest/v1` (task 1.34): the evidence coordinator's manifest of
//! exactly the signed check statements required for one candidate and policy.
//!
//! ```text
//! tag(evidencemanifest/v1) + SH + CTX + ID(candidate) + ID(policy)
//!   + U(requiredCount) + L(ID(checkstmt))
//! ```
//!
//! `requiredCount` is the count of statements and the statement list is sorted
//! by encoded bytes and unique. Every statement ID must name a `checkstmt`
//! bound to the same candidate and policy. The core has no `checkstmt` decoder
//! here, so the caller supplies those bindings to
//! [`EvidenceManifest::check_statements`]. The evidence coordinator's signature
//! is outside the payload and is never part of this encoding.
//!
//! Status `companion-gated` (wire table row 1.34, decision DW-04, requirement
//! 11.4): the codec encodes and decodes, and [`EvidenceManifest::admit`] always
//! refuses until a signed capability manifest enables the format.

use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::rec_codec::{
    check_record_size, put_id, put_id_list, put_u64, Ctx, Reader, RecordError, RecordErrorKind,
    SignedHeader, TypedId,
};

/// The exact tag, including the terminal NUL (26 bytes).
pub const TAG: &[u8] = b"pqvcs/evidencemanifest/v1\0";

/// The candidate and policy to which one check statement is bound.
///
/// The caller obtains this triple by decoding or otherwise validating the
/// named `checkstmt`; the manifest codec does not trust the statement ID alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatementBinding {
    /// ID of the check statement payload.
    pub id: TypedId,
    /// Candidate the statement covers.
    pub candidate: TypedId,
    /// Policy the statement was run under.
    pub policy: TypedId,
}

/// A decoded `evidencemanifest/v1` payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceManifest {
    /// Signed header of the evidence coordinator's key.
    pub header: SignedHeader,
    /// Scope.
    pub ctx: Ctx,
    /// Candidate whose evidence is manifested.
    pub candidate: TypedId,
    /// Policy whose required checks are manifested.
    pub policy: TypedId,
    /// Required statement count; decoding requires it to equal the list count.
    pub required_count: u64,
    /// Statement IDs, sorted by encoded bytes and unique.
    pub statements: Vec<TypedId>,
    /// Offset of each statement ID item in the decoded record, meaning the
    /// first byte of its algorithm-name `N` prefix. Kept so a scope failure can
    /// name the exact statement item.
    pub statement_offsets: Vec<usize>,
}

fn encoded_id_len(id: &TypedId) -> usize {
    id.alg
        .name()
        .len()
        .saturating_add(id.digest.len())
        .saturating_add(8)
}

fn item_offsets(items_start: usize, statements: &[TypedId]) -> Vec<usize> {
    let mut offsets = Vec::with_capacity(statements.len());
    let mut at = items_start;
    for id in statements {
        offsets.push(at);
        at = at.saturating_add(encoded_id_len(id));
    }
    offsets
}

impl EvidenceManifest {
    /// Decodes exactly one payload.
    pub fn decode(input: &[u8]) -> Result<Self, RecordError> {
        check_record_size(input)?;
        let mut r = Reader::new(input);
        r.tag(TAG)?;
        let header = r.signed_header()?;
        let ctx = r.ctx()?;
        let candidate = r.id()?;
        let policy = r.id()?;
        let required_at = r.pos();
        let required_count = r.u64()?;
        let statements_at = r.pos();
        let statements = r.id_list(false)?;
        let list_count = u64::try_from(statements.len()).unwrap_or(u64::MAX);
        if required_count != list_count {
            return Err(RecordError::new(
                RecordErrorKind::InvalidValue,
                required_at.saturating_add(7),
            ));
        }
        let statement_offsets = item_offsets(statements_at.saturating_add(4), &statements);
        r.finish()?;
        Ok(Self {
            header,
            ctx,
            candidate,
            policy,
            required_count,
            statements,
            statement_offsets,
        })
    }

    /// Canonical bytes; `encode(decode(b)) == b` for every accepted input.
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        let mut out = Vec::from(TAG);
        self.header.encode(&mut out)?;
        self.ctx.encode(&mut out)?;
        put_id(&mut out, &self.candidate)?;
        put_id(&mut out, &self.policy)?;
        put_u64(&mut out, self.required_count);
        put_id_list(&mut out, &self.statements)?;
        Ok(out)
    }

    /// Admission while this format is companion-gated.
    ///
    /// The refusal is unconditional at this layer: neither an active nor an
    /// inactive profile can admit the record until a signed capability manifest
    /// enables the format. The profile set remains part of the boundary so
    /// enabling the format does not require a signature change here.
    pub fn admit(&self, _active: &ProfileSet) -> Result<(), RecordError> {
        Err(RecordError::companion_gated())
    }

    /// Checks that every statement names a caller-validated `checkstmt` bound
    /// to this manifest's candidate and policy. A statement with no matching
    /// binding, or whose binding names another candidate or policy, is
    /// `ScopeMismatch` at the start of that statement ID item in the record.
    pub fn check_statements(&self, bound: &[StatementBinding]) -> Result<(), RecordError> {
        for (index, statement) in self.statements.iter().enumerate() {
            let in_scope = bound.iter().any(|binding| {
                binding.id.eq(statement)
                    && binding.candidate.eq(&self.candidate)
                    && binding.policy.eq(&self.policy)
            });
            if !in_scope {
                let at = self.statement_offsets.get(index).copied().unwrap_or(0);
                return Err(RecordError::new(RecordErrorKind::ScopeMismatch, at));
            }
        }
        Ok(())
    }
}
