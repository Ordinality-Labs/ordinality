//! `delegation-revocation/v1` wire records (approved wire table 1.19).
//!
//! A delegation revocation is a core repository entry that invalidates exactly
//! one previously accepted delegation grant. Its payload is
//!
//! ```text
//! tag(pqvcs/delegation-revocation/v1) || CTX || ID(grant) || U(reason)
//! ```
//!
//! `U` is a big-endian `u64`, `N` a big-endian `u32`, `B(x)` is `N(len)||x`,
//! `D` is a 16-byte `B`, and `ID` is `B("sha384"|"sha512")||B(digest)` with a
//! 48-byte digest for SHA-384 or a 64-byte digest for SHA-512. `CTX` is
//! `D(domain)||D(journal)||B(repo)||D(targetLog)||U(policyEpoch)`. Because the
//! carrier is `RepoAccepted -> R`, this record's `repo` is never the empty
//! domain-operation encoding: it is exactly the 16 raw repository bytes.
//!
//! The core computes no hashes and does not scan repository state by itself.
//! Decoding therefore takes [`Expect`]: the pinned context and the verifier's
//! exact snapshot of grant payload IDs present in that repository. A grant ID
//! outside that snapshot is the table's `ScopeMismatch` refusal.
//!
//! This module is self-contained. It is only the canonical byte boundary and
//! the profile/status admission gate; authorization of the delegator or of an
//! old-policy threshold is checked outside this codec.

#![warn(missing_docs)]

use std::collections::BTreeSet;

use crate::field_wire::{encode_repo_ctx, put_b, put_u, FieldWireError, Reader};
use pqvcs_server_foundation::config::ProfileSet;

/// Exact record tag, including its terminal NUL (31 bytes).
pub const TAG: &[u8] = b"pqvcs/delegation-revocation/v1\0";
/// Width of every `D` identifier and of the repository identifier in `CTX`.
pub const CTX_ID_LEN: usize = 16;
/// Digest width for SHA-384 object IDs.
pub const SHA384_DIGEST_LEN: usize = 48;
/// Digest width for SHA-512 object IDs.
pub const SHA512_DIGEST_LEN: usize = 64;

/// Refusal labels used by this wire format, from table section 3.1.
pub use crate::field_wire::BaseErrorLabel as ErrorLabel;

/// A wire refusal with the table field name and decisive byte offset.
pub type WireError = FieldWireError<ErrorLabel>;

/// Hash algorithm named by a payload `ID`.
pub use pqvcs_server_foundation::rec_codec::HashAlg as HashAlgorithm;

/// A typed payload object ID.
///
/// The digest must be exactly [`HashAlgorithm::digest_len`] bytes. Public
/// fields mean callers can construct a bad width, so the encoder revalidates
/// that invariant instead of emitting non-canonical bytes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct PayloadId {
    /// Hash algorithm.
    pub algorithm: HashAlgorithm,
    /// Raw digest bytes.
    pub digest: Vec<u8>,
}

/// The record context (`CTX`) pinned to the repository log `R`.
pub use crate::field_wire::RepoCtx as Ctx;

/// Verifier pins supplied to decoding.
///
/// `grants_in_repo` is the exact set of payload IDs of delegation grants
/// present in the repository `R` named by `ctx.repo` before this entry. The
/// codec does not hash or scan the log; this membership snapshot is the
/// smallest information sufficient to enforce the table's same-`R` rule at
/// this boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expect {
    /// Expected context.
    pub ctx: Ctx,
    /// Payload IDs of old grants present in the same repository.
    pub grants_in_repo: BTreeSet<PayloadId>,
}

/// Reason for revoking the delegation grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RevocationReason {
    /// 1: the delegator withdraws the grant.
    Withdraw,
    /// 2: an administrator revokes the grant under the old policy.
    AdminRevoke,
}

impl RevocationReason {
    /// Wire discriminant.
    pub const fn code(self) -> u64 {
        match self {
            Self::Withdraw => 1,
            Self::AdminRevoke => 2,
        }
    }

    fn from_code(code: u64) -> Option<Self> {
        match code {
            1 => Some(Self::Withdraw),
            2 => Some(Self::AdminRevoke),
            _ => None,
        }
    }
}

/// A decoded `delegation-revocation/v1` record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegationRevocation {
    /// Repository context.
    pub ctx: Ctx,
    /// Payload ID of the old grant invalidated by this entry.
    pub grant: PayloadId,
    /// Revocation reason.
    pub reason: RevocationReason,
}

impl DelegationRevocation {
    /// Decodes exactly one canonical record against the verifier's pins.
    pub fn decode(bytes: &[u8], expect: &Expect) -> Result<Self, WireError> {
        let mut reader = Reader::new(bytes);
        reader.tag(TAG)?;
        let ctx = decode_ctx(&mut reader, expect)?;
        let (grant, grant_at) = decode_payload_id(&mut reader)?;
        if !expect.grants_in_repo.contains(&grant) {
            return Err(WireError::new(ErrorLabel::ScopeMismatch, "grant", grant_at));
        }
        let (reason_code, reason_at) = reader.u("reason")?;
        let reason = RevocationReason::from_code(reason_code)
            .ok_or_else(|| WireError::new(ErrorLabel::InvalidValue, "reason", reason_at))?;
        reader.finish()?;
        Ok(Self { ctx, grant, reason })
    }

    /// Encodes this record in canonical byte form.
    ///
    /// The public digest field makes a wrong width constructible; the encoder
    /// refuses it with the same `Malformed` position the decoder assigns to a
    /// fixed-width digest of the wrong length.
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        let mut out = Vec::new();
        out.extend_from_slice(TAG);
        encode_repo_ctx(&self.ctx, &mut out, false)?;
        put_b(&mut out, self.grant.algorithm.name(), "grant.alg")?;
        let digest_prefix = out.len();
        if self.grant.digest.len() != self.grant.algorithm.digest_len() {
            return Err(WireError::new(
                ErrorLabel::Malformed,
                "grant.digest",
                digest_prefix,
            ));
        }
        put_b(&mut out, &self.grant.digest, "grant.digest")?;
        put_u(&mut out, self.reason.code());
        Ok(out)
    }

    /// Authoritative core profile/status admission gate.
    ///
    /// This format has no signed header, so there is no signer profile to
    /// compare with `active`. Because table row 1.19 has status `core`, a
    /// canonically encodable record passes this gate independent of which
    /// otherwise valid profile set is active. The same-`R` grant rule is not
    /// a profile gate: it is enforced when bytes are decoded against
    /// [`Expect`]. A refusal allocates no state and a repeated call is
    /// deterministic.
    pub fn admit(&self, _active: &ProfileSet) -> Result<(), WireError> {
        self.encode().map(|_| ())
    }
}

fn decode_ctx(reader: &mut Reader<'_>, expect: &Expect) -> Result<Ctx, WireError> {
    let domain_span = reader.fixed_b(CTX_ID_LEN, "ctx.domain")?;
    let domain = array16(domain_span.bytes);
    if domain != expect.ctx.domain {
        return Err(WireError::new(
            ErrorLabel::ScopeMismatch,
            "ctx.domain",
            domain_span.content,
        ));
    }

    let journal_span = reader.fixed_b(CTX_ID_LEN, "ctx.journal")?;
    let journal = array16(journal_span.bytes);
    if journal != expect.ctx.journal {
        return Err(WireError::new(
            ErrorLabel::ScopeMismatch,
            "ctx.journal",
            journal_span.content,
        ));
    }

    let repo_span = reader.fixed_b(CTX_ID_LEN, "ctx.repo")?;
    let repo = array16(repo_span.bytes);
    if repo != expect.ctx.repo {
        return Err(WireError::new(
            ErrorLabel::ScopeMismatch,
            "ctx.repo",
            repo_span.content,
        ));
    }

    let target_log_span = reader.fixed_b(CTX_ID_LEN, "ctx.targetLog")?;
    let target_log = array16(target_log_span.bytes);
    if target_log != expect.ctx.target_log {
        return Err(WireError::new(
            ErrorLabel::ScopeMismatch,
            "ctx.targetLog",
            target_log_span.content,
        ));
    }

    let (policy_epoch, epoch_at) = reader.u("ctx.policyEpoch")?;
    if policy_epoch != expect.ctx.policy_epoch {
        return Err(WireError::new(
            ErrorLabel::ScopeMismatch,
            "ctx.policyEpoch",
            epoch_at,
        ));
    }

    Ok(Ctx {
        domain,
        journal,
        repo,
        target_log,
        policy_epoch,
    })
}

fn decode_payload_id(reader: &mut Reader<'_>) -> Result<(PayloadId, usize), WireError> {
    let algorithm_span = reader.b("grant.alg")?;
    let algorithm = HashAlgorithm::from_name(algorithm_span.bytes).ok_or_else(|| {
        WireError::new(
            ErrorLabel::InvalidValue,
            "grant.alg",
            algorithm_span.content,
        )
    })?;
    let digest_span = reader.fixed_b(algorithm.digest_len(), "grant.digest")?;
    Ok((
        PayloadId {
            algorithm,
            digest: digest_span.bytes.to_vec(),
        },
        algorithm_span.content,
    ))
}

fn array16(bytes: &[u8]) -> [u8; CTX_ID_LEN] {
    let mut out = [0u8; CTX_ID_LEN];
    out.copy_from_slice(bytes);
    out
}
