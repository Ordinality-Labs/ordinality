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
use std::fmt;

use crate::config::ProfileSet;
use crate::error::{DomainError, RefusalReason};

/// Exact record tag, including its terminal NUL (31 bytes).
pub const TAG: &[u8] = b"pqvcs/delegation-revocation/v1\0";
/// Width of every `D` identifier and of the repository identifier in `CTX`.
pub const CTX_ID_LEN: usize = 16;
/// Digest width for SHA-384 object IDs.
pub const SHA384_DIGEST_LEN: usize = 48;
/// Digest width for SHA-512 object IDs.
pub const SHA512_DIGEST_LEN: usize = 64;

/// Refusal labels used by this wire format, from table section 3.1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ErrorLabel {
    /// The tag is not exactly `pqvcs/delegation-revocation/v1\0`.
    UnknownRecord,
    /// The record's capability, era, carrier, purpose or profile is not enabled.
    NotEnabled,
    /// Input ends inside a fixed-width scalar or length prefix.
    Truncated,
    /// Bytes remain after the final field.
    TrailingBytes,
    /// A length exceeds the remaining input or a stated fixed width.
    Malformed,
    /// A value is outside its closed set, range or canonical form.
    InvalidValue,
    /// A bound context identifier or the named grant differs from its pin.
    ScopeMismatch,
}

impl ErrorLabel {
    /// Stable machine-readable refusal code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::UnknownRecord => "ERR_WIRE_UNKNOWN_RECORD",
            Self::NotEnabled => "ERR_WIRE_NOT_ENABLED",
            Self::Truncated => "ERR_WIRE_TRUNCATED",
            Self::TrailingBytes => "ERR_WIRE_TRAILING_BYTES",
            Self::Malformed => "ERR_WIRE_MALFORMED",
            Self::InvalidValue => "ERR_WIRE_INVALID_VALUE",
            Self::ScopeMismatch => "ERR_WIRE_SCOPE_MISMATCH",
        }
    }
}

/// A wire refusal with the table field name and decisive byte offset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireError {
    /// Refusal label.
    pub label: ErrorLabel,
    /// Field path using the names in the wire table.
    pub field: &'static str,
    /// Zero-based byte offset prescribed by table section 3.1/3.1a.
    pub offset: usize,
}

impl WireError {
    const fn new(label: ErrorLabel, field: &'static str, offset: usize) -> Self {
        Self {
            label,
            field,
            offset,
        }
    }
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} in {} at byte {}",
            self.label.code(),
            self.field,
            self.offset
        )
    }
}

impl std::error::Error for WireError {}

impl From<WireError> for DomainError {
    fn from(error: WireError) -> Self {
        let reason = match error.label {
            ErrorLabel::NotEnabled => RefusalReason::CapabilityUnavailable,
            ErrorLabel::ScopeMismatch => match error.field {
                "ctx.domain" => RefusalReason::AuthorityDomainMismatch,
                "ctx.repo" | "grant" => RefusalReason::RepoLogMismatch,
                "ctx.journal" | "ctx.targetLog" => RefusalReason::LogIdMismatch,
                "ctx.policyEpoch" => RefusalReason::AuthorityEraMismatch,
                _ => RefusalReason::MalformedInput,
            },
            ErrorLabel::UnknownRecord
            | ErrorLabel::Truncated
            | ErrorLabel::TrailingBytes
            | ErrorLabel::Malformed
            | ErrorLabel::InvalidValue => RefusalReason::MalformedInput,
        };
        DomainError::refused(reason)
    }
}

/// Hash algorithm named by a payload `ID`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum HashAlgorithm {
    /// SHA-384, with a 48-byte digest.
    Sha384,
    /// SHA-512, with a 64-byte digest.
    Sha512,
}

impl HashAlgorithm {
    /// ASCII algorithm identifier on the wire.
    pub const fn name(self) -> &'static [u8] {
        match self {
            Self::Sha384 => b"sha384",
            Self::Sha512 => b"sha512",
        }
    }

    /// Exact digest width in bytes.
    pub const fn digest_len(self) -> usize {
        match self {
            Self::Sha384 => SHA384_DIGEST_LEN,
            Self::Sha512 => SHA512_DIGEST_LEN,
        }
    }

    fn from_name(name: &[u8]) -> Option<Self> {
        if name == b"sha384" {
            Some(Self::Sha384)
        } else if name == b"sha512" {
            Some(Self::Sha512)
        } else {
            None
        }
    }
}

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
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Ctx {
    /// Authority domain identifier.
    pub domain: [u8; CTX_ID_LEN],
    /// Domain journal identifier.
    pub journal: [u8; CTX_ID_LEN],
    /// Raw 16-byte repository identifier.
    pub repo: [u8; CTX_ID_LEN],
    /// Target repository-log identifier.
    pub target_log: [u8; CTX_ID_LEN],
    /// Policy epoch.
    pub policy_epoch: u64,
}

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
        encode_ctx(&self.ctx, &mut out)?;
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

fn encode_ctx(ctx: &Ctx, out: &mut Vec<u8>) -> Result<(), WireError> {
    put_b(out, &ctx.domain, "ctx.domain")?;
    put_b(out, &ctx.journal, "ctx.journal")?;
    put_b(out, &ctx.repo, "ctx.repo")?;
    put_b(out, &ctx.target_log, "ctx.targetLog")?;
    put_u(out, ctx.policy_epoch);
    Ok(())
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

fn put_u(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn put_n(out: &mut Vec<u8>, len: usize, field: &'static str) -> Result<(), WireError> {
    let at = out.len();
    let len = u32::try_from(len).map_err(|_| WireError::new(ErrorLabel::Malformed, field, at))?;
    out.extend_from_slice(&len.to_be_bytes());
    Ok(())
}

fn put_b(out: &mut Vec<u8>, bytes: &[u8], field: &'static str) -> Result<usize, WireError> {
    put_n(out, bytes.len(), field)?;
    let content = out.len();
    out.extend_from_slice(bytes);
    Ok(content)
}

/// A byte-string span and the positions needed by table section 3.1a.
#[derive(Debug, Clone, Copy)]
struct Span<'a> {
    bytes: &'a [u8],
    prefix: usize,
    content: usize,
}

/// Forward-only input cursor. All multi-byte arithmetic is checked before use.
#[derive(Debug)]
struct Reader<'a> {
    input: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(input: &'a [u8]) -> Self {
        Self { input, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.input.len().saturating_sub(self.pos)
    }

    fn take(&mut self, len: usize, field: &'static str) -> Result<&'a [u8], WireError> {
        let end = self
            .pos
            .checked_add(len)
            .filter(|end| *end <= self.input.len());
        let Some(end) = end else {
            return Err(WireError::new(
                ErrorLabel::Truncated,
                field,
                self.input.len(),
            ));
        };
        let bytes = self
            .input
            .get(self.pos..end)
            .ok_or_else(|| WireError::new(ErrorLabel::Truncated, field, self.input.len()))?;
        self.pos = end;
        Ok(bytes)
    }

    fn tag(&mut self, tag: &[u8]) -> Result<(), WireError> {
        if self.input.len() < tag.len() {
            if tag.starts_with(self.input) {
                return Err(WireError::new(
                    ErrorLabel::Truncated,
                    "tag",
                    self.input.len(),
                ));
            }
            return Err(WireError::new(ErrorLabel::UnknownRecord, "tag", 0));
        }
        if self.input.get(..tag.len()) == Some(tag) {
            self.pos = tag.len();
            Ok(())
        } else {
            Err(WireError::new(ErrorLabel::UnknownRecord, "tag", 0))
        }
    }

    fn u(&mut self, field: &'static str) -> Result<(u64, usize), WireError> {
        let start = self.pos;
        let bytes = self.take(8, field)?;
        let mut raw = [0u8; 8];
        raw.copy_from_slice(bytes);
        Ok((u64::from_be_bytes(raw), start.saturating_add(7)))
    }

    fn n(&mut self, field: &'static str) -> Result<(u32, usize), WireError> {
        let prefix = self.pos;
        let bytes = self.take(4, field)?;
        let mut raw = [0u8; 4];
        raw.copy_from_slice(bytes);
        Ok((u32::from_be_bytes(raw), prefix))
    }

    fn b(&mut self, field: &'static str) -> Result<Span<'a>, WireError> {
        let (len32, prefix) = self.n(field)?;
        let len = usize::try_from(len32)
            .map_err(|_| WireError::new(ErrorLabel::Malformed, field, prefix))?;
        if len > self.remaining() {
            return Err(WireError::new(ErrorLabel::Malformed, field, prefix));
        }
        let content = self.pos;
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| WireError::new(ErrorLabel::Malformed, field, prefix))?;
        let bytes = self
            .input
            .get(self.pos..end)
            .ok_or_else(|| WireError::new(ErrorLabel::Malformed, field, prefix))?;
        self.pos = end;
        Ok(Span {
            bytes,
            prefix,
            content,
        })
    }

    fn fixed_b(&mut self, width: usize, field: &'static str) -> Result<Span<'a>, WireError> {
        let span = self.b(field)?;
        if span.bytes.len() == width {
            Ok(span)
        } else {
            Err(WireError::new(ErrorLabel::Malformed, field, span.prefix))
        }
    }

    fn finish(&self) -> Result<(), WireError> {
        if self.pos == self.input.len() {
            Ok(())
        } else {
            Err(WireError::new(
                ErrorLabel::TrailingBytes,
                "trailing",
                self.pos,
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    // Feature: m4-server-core, Property AT-13/AT-C11: delegation-revocation/v1 wire codec and admission
    use super::*;
    use crate::config::Profile;

    const TAG_LEN: usize = 31;
    const TOTAL_LEN: usize = 189;
    const SHA512_TOTAL_LEN: usize = 205;
    const CTX_DOMAIN_PREFIX: usize = 31;
    const CTX_DOMAIN_CONTENT: usize = 35;
    const CTX_JOURNAL_PREFIX: usize = 51;
    const CTX_JOURNAL_CONTENT: usize = 55;
    const CTX_REPO_PREFIX: usize = 71;
    const CTX_REPO_CONTENT: usize = 75;
    const CTX_TARGET_LOG_PREFIX: usize = 91;
    const CTX_TARGET_LOG_CONTENT: usize = 95;
    const CTX_POLICY_EPOCH_START: usize = 111;
    const CTX_POLICY_EPOCH_AT: usize = 118;
    const GRANT_ALG_PREFIX: usize = 119;
    const GRANT_ALG_CONTENT: usize = 123;
    const GRANT_DIGEST_PREFIX: usize = 129;
    const GRANT_DIGEST_CONTENT: usize = 133;
    const REASON_START: usize = 181;
    const REASON_AT: usize = 188;

    fn test_n(value: usize) -> Vec<u8> {
        u32::try_from(value).unwrap().to_be_bytes().to_vec()
    }

    fn test_u(value: u64) -> Vec<u8> {
        value.to_be_bytes().to_vec()
    }

    fn test_b(bytes: &[u8]) -> Vec<u8> {
        let mut out = test_n(bytes.len());
        out.extend_from_slice(bytes);
        out
    }

    fn test_d(fill: u8) -> Vec<u8> {
        test_b(&[fill; CTX_ID_LEN])
    }

    #[derive(Clone)]
    struct Parts(Vec<(&'static str, Vec<u8>)>);

    impl Parts {
        fn bytes(&self) -> Vec<u8> {
            self.0
                .iter()
                .flat_map(|(_, bytes)| bytes.iter().copied())
                .collect()
        }

        fn with(&self, name: &str, replacement: Vec<u8>) -> Self {
            let mut out = self.clone();
            let mut found = false;
            for (part, bytes) in &mut out.0 {
                if *part == name {
                    *bytes = replacement.clone();
                    found = true;
                }
            }
            assert!(found, "unknown test part {name}");
            out
        }
    }

    fn good_parts() -> Parts {
        Parts(vec![
            ("tag", b"pqvcs/delegation-revocation/v1\0".to_vec()),
            ("ctx.domain", test_d(1)),
            ("ctx.journal", test_d(2)),
            ("ctx.repo", test_d(3)),
            ("ctx.targetLog", test_d(4)),
            ("ctx.policyEpoch", test_u(7)),
            ("grant.alg", test_b(b"sha384")),
            ("grant.digest", test_b(&[9; SHA384_DIGEST_LEN])),
            ("reason", test_u(1)),
        ])
    }

    fn good_bytes() -> Vec<u8> {
        good_parts().bytes()
    }

    fn with_part(name: &str, replacement: Vec<u8>) -> Vec<u8> {
        good_parts().with(name, replacement).bytes()
    }

    fn ctx_value() -> Ctx {
        Ctx {
            domain: [1; CTX_ID_LEN],
            journal: [2; CTX_ID_LEN],
            repo: [3; CTX_ID_LEN],
            target_log: [4; CTX_ID_LEN],
            policy_epoch: 7,
        }
    }

    fn grant_id() -> PayloadId {
        PayloadId {
            algorithm: HashAlgorithm::Sha384,
            digest: vec![9; SHA384_DIGEST_LEN],
        }
    }

    fn expect() -> Expect {
        Expect {
            ctx: ctx_value(),
            grants_in_repo: BTreeSet::from([grant_id()]),
        }
    }

    fn expected_record() -> DelegationRevocation {
        DelegationRevocation {
            ctx: ctx_value(),
            grant: grant_id(),
            reason: RevocationReason::Withdraw,
        }
    }

    fn decode(bytes: &[u8]) -> Result<DelegationRevocation, WireError> {
        DelegationRevocation::decode(bytes, &expect())
    }

    fn error(label: ErrorLabel, field: &'static str, offset: usize) -> WireError {
        WireError::new(label, field, offset)
    }

    fn assert_decode_error(bytes: &[u8], label: ErrorLabel, field: &'static str, offset: usize) {
        assert_eq!(decode(bytes), Err(error(label, field, offset)));
    }

    fn write_u32(bytes: &mut [u8], at: usize, value: u32) {
        bytes[at..at + 4].copy_from_slice(&value.to_be_bytes());
    }

    fn write_u64(bytes: &mut [u8], at: usize, value: u64) {
        bytes[at..at + 8].copy_from_slice(&value.to_be_bytes());
    }

    #[test]
    fn positive_vector_decodes_and_reencodes_byte_for_byte() {
        let bytes = good_bytes();
        const TAG_HEX: [u8; TAG_LEN] = [
            0x70, 0x71, 0x76, 0x63, 0x73, 0x2f, 0x64, 0x65, 0x6c, 0x65, 0x67, 0x61, 0x74, 0x69,
            0x6f, 0x6e, 0x2d, 0x72, 0x65, 0x76, 0x6f, 0x63, 0x61, 0x74, 0x69, 0x6f, 0x6e, 0x2f,
            0x76, 0x31, 0x00,
        ];
        assert_eq!(&bytes[..TAG_LEN], &TAG_HEX);
        assert_eq!(bytes.len(), TOTAL_LEN);
        assert_eq!(
            &bytes[CTX_DOMAIN_PREFIX..CTX_DOMAIN_PREFIX + 4],
            &16_u32.to_be_bytes()
        );
        assert_eq!(
            &bytes[CTX_DOMAIN_CONTENT..CTX_DOMAIN_CONTENT + CTX_ID_LEN],
            &[1; CTX_ID_LEN]
        );
        assert_eq!(
            &bytes[CTX_REPO_CONTENT..CTX_REPO_CONTENT + CTX_ID_LEN],
            &[3; CTX_ID_LEN]
        );
        assert_eq!(
            &bytes[CTX_POLICY_EPOCH_START..CTX_POLICY_EPOCH_START + 8],
            &7_u64.to_be_bytes()
        );
        assert_eq!(&bytes[GRANT_ALG_CONTENT..GRANT_ALG_CONTENT + 6], b"sha384");
        assert_eq!(
            &bytes[GRANT_DIGEST_PREFIX..GRANT_DIGEST_PREFIX + 4],
            &48_u32.to_be_bytes()
        );
        assert_eq!(&bytes[REASON_START..REASON_START + 8], &1_u64.to_be_bytes());

        let record = decode(&bytes).unwrap();
        assert_eq!(record, expected_record());
        assert_eq!(record.encode().unwrap(), bytes);
        assert_eq!(
            record.admit(&ProfileSet::singleton(Profile::Strict)),
            Ok(())
        );
    }

    #[test]
    fn sha512_id_and_admin_revoke_roundtrip() {
        let bytes = good_parts()
            .with("grant.alg", test_b(b"sha512"))
            .with("grant.digest", test_b(&[0x51; SHA512_DIGEST_LEN]))
            .with("reason", test_u(2))
            .bytes();
        assert_eq!(bytes.len(), SHA512_TOTAL_LEN);
        let sha512_id = PayloadId {
            algorithm: HashAlgorithm::Sha512,
            digest: vec![0x51; SHA512_DIGEST_LEN],
        };
        let pins = Expect {
            ctx: ctx_value(),
            grants_in_repo: BTreeSet::from([sha512_id.clone()]),
        };
        let record = DelegationRevocation::decode(&bytes, &pins).unwrap();
        assert_eq!(record.grant, sha512_id);
        assert_eq!(record.reason, RevocationReason::AdminRevoke);
        assert_eq!(record.encode().unwrap(), bytes);
    }

    #[test]
    fn near_miss_tags_are_unknown_record_at_zero() {
        for tag in [
            &b"pqvcs/delegation-revocation/v2\0"[..],
            b"pqvcs/Delegation-revocation/v1\0",
            b"pqvcs/delegation-revocation/v1x",
            b"pqvcs/delegation-revocation/v9\0",
        ] {
            assert_eq!(tag.len(), TAG_LEN);
            assert_decode_error(
                &with_part("tag", tag.to_vec()),
                ErrorLabel::UnknownRecord,
                "tag",
                0,
            );
        }
    }

    #[test]
    fn ctx_scope_negatives_have_exact_positions() {
        for (content_at, field) in [
            (CTX_DOMAIN_CONTENT, "ctx.domain"),
            (CTX_JOURNAL_CONTENT, "ctx.journal"),
            (CTX_REPO_CONTENT, "ctx.repo"),
            (CTX_TARGET_LOG_CONTENT, "ctx.targetLog"),
        ] {
            let mut bad = good_bytes();
            bad[content_at] ^= 0x80;
            assert_decode_error(&bad, ErrorLabel::ScopeMismatch, field, content_at);
        }
        assert_decode_error(
            &with_part("ctx.policyEpoch", test_u(8)),
            ErrorLabel::ScopeMismatch,
            "ctx.policyEpoch",
            CTX_POLICY_EPOCH_AT,
        );
    }

    #[test]
    fn ctx_width_and_length_negatives_have_exact_positions() {
        for (part, prefix, field) in [
            ("ctx.domain", CTX_DOMAIN_PREFIX, "ctx.domain"),
            ("ctx.journal", CTX_JOURNAL_PREFIX, "ctx.journal"),
            ("ctx.repo", CTX_REPO_PREFIX, "ctx.repo"),
            ("ctx.targetLog", CTX_TARGET_LOG_PREFIX, "ctx.targetLog"),
        ] {
            assert_decode_error(
                &with_part(part, test_b(&[7; CTX_ID_LEN - 1])),
                ErrorLabel::Malformed,
                field,
                prefix,
            );
        }
        assert_decode_error(
            &with_part("ctx.repo", test_b(&[])),
            ErrorLabel::Malformed,
            "ctx.repo",
            CTX_REPO_PREFIX,
        );

        let mut huge_domain = good_bytes();
        write_u32(&mut huge_domain, CTX_DOMAIN_PREFIX, u32::MAX);
        assert_decode_error(
            &huge_domain,
            ErrorLabel::Malformed,
            "ctx.domain",
            CTX_DOMAIN_PREFIX,
        );
    }

    #[test]
    fn grant_algorithm_and_digest_negatives_have_exact_positions() {
        for algorithm in [&b"sha256"[..], b"SHA384", b"sha384\0"] {
            assert_decode_error(
                &with_part("grant.alg", test_b(algorithm)),
                ErrorLabel::InvalidValue,
                "grant.alg",
                GRANT_ALG_CONTENT,
            );
        }

        for width in [SHA384_DIGEST_LEN - 1, SHA384_DIGEST_LEN + 1] {
            assert_decode_error(
                &with_part("grant.digest", test_b(&vec![9; width])),
                ErrorLabel::Malformed,
                "grant.digest",
                GRANT_DIGEST_PREFIX,
            );
        }

        let mut huge_digest = good_bytes();
        write_u32(&mut huge_digest, GRANT_DIGEST_PREFIX, u32::MAX);
        assert_decode_error(
            &huge_digest,
            ErrorLabel::Malformed,
            "grant.digest",
            GRANT_DIGEST_PREFIX,
        );
    }

    #[test]
    fn grant_outside_the_repository_is_scope_mismatch() {
        let mut foreign = good_bytes();
        foreign[GRANT_DIGEST_CONTENT] ^= 0x80;
        assert_decode_error(
            &foreign,
            ErrorLabel::ScopeMismatch,
            "grant",
            GRANT_ALG_CONTENT,
        );

        let sha512_foreign = good_parts()
            .with("grant.alg", test_b(b"sha512"))
            .with("grant.digest", test_b(&[0x51; SHA512_DIGEST_LEN]))
            .bytes();
        assert_decode_error(
            &sha512_foreign,
            ErrorLabel::ScopeMismatch,
            "grant",
            GRANT_ALG_CONTENT,
        );
    }

    #[test]
    fn reason_and_trailing_negatives_have_exact_positions() {
        for code in [0_u64, 3, u64::MAX] {
            let mut bad = good_bytes();
            write_u64(&mut bad, REASON_START, code);
            assert_decode_error(&bad, ErrorLabel::InvalidValue, "reason", REASON_AT);
        }

        let mut trailing = good_bytes();
        trailing.push(0);
        assert_decode_error(&trailing, ErrorLabel::TrailingBytes, "trailing", TOTAL_LEN);
    }

    #[test]
    fn every_truncation_length_is_refused_without_a_panic() {
        let good = good_bytes();
        for cut in 0..good.len() {
            let err = decode(&good[..cut]).unwrap_err();
            match err.label {
                ErrorLabel::Truncated => assert_eq!(err.offset, cut, "cut {cut}"),
                ErrorLabel::Malformed => assert!(err.offset < cut, "cut {cut}: {err:?}"),
                other => panic!("cut {cut}: {other:?}"),
            }
        }
    }

    #[test]
    fn huge_lengths_are_refused_before_allocation() {
        let mut tiny = b"pqvcs/delegation-revocation/v1\0".to_vec();
        tiny.extend_from_slice(&u32::MAX.to_be_bytes());
        assert_decode_error(
            &tiny,
            ErrorLabel::Malformed,
            "ctx.domain",
            CTX_DOMAIN_PREFIX,
        );

        let mut huge_algorithm = good_bytes();
        write_u32(&mut huge_algorithm, GRANT_ALG_PREFIX, u32::MAX);
        assert_decode_error(
            &huge_algorithm,
            ErrorLabel::Malformed,
            "grant.alg",
            GRANT_ALG_PREFIX,
        );

        let mut huge_digest = good_bytes();
        write_u32(&mut huge_digest, GRANT_DIGEST_PREFIX, u32::MAX);
        assert_decode_error(
            &huge_digest,
            ErrorLabel::Malformed,
            "grant.digest",
            GRANT_DIGEST_PREFIX,
        );
    }

    #[test]
    fn encoder_and_admission_refuse_a_bad_digest_width() {
        let active = ProfileSet::singleton(Profile::Strict);
        let mut record = expected_record();
        record.grant.digest = vec![9; SHA384_DIGEST_LEN - 1];
        let refusal = error(ErrorLabel::Malformed, "grant.digest", GRANT_DIGEST_PREFIX);
        assert_eq!(record.encode(), Err(refusal.clone()));
        assert_eq!(record.admit(&active), Err(refusal.clone()));
        assert_eq!(record.admit(&active), Err(refusal));
    }

    #[test]
    fn no_signed_header_means_admission_is_profile_independent_for_core() {
        let record = decode(&good_bytes()).unwrap();
        assert_eq!(
            record.admit(&ProfileSet::singleton(Profile::Strict)),
            Ok(())
        );
        assert_eq!(
            record.admit(&ProfileSet::singleton(Profile::Default)),
            Ok(())
        );
        assert_eq!(record.admit(&ProfileSet::all()), Ok(()));
    }

    #[test]
    fn refusals_are_deterministic_and_do_not_change_inputs_or_records() {
        let good = good_bytes();
        let good_before = good.clone();
        let first = decode(&good);
        let second = decode(&good);
        assert_eq!(first, second);
        assert_eq!(good, good_before);

        let mut bad = good_bytes();
        bad[GRANT_DIGEST_CONTENT] ^= 0x80;
        let bad_before = bad.clone();
        let first_error = decode(&bad).unwrap_err();
        let second_error = decode(&bad).unwrap_err();
        assert_eq!(first_error, second_error);
        assert_eq!(bad, bad_before);

        let mut record = expected_record();
        record.grant.digest = vec![9; SHA384_DIGEST_LEN - 1];
        let record_before = record.clone();
        let active = ProfileSet::singleton(Profile::Default);
        let first_refusal = record.admit(&active).unwrap_err();
        let second_refusal = record.admit(&active).unwrap_err();
        assert_eq!(first_refusal, second_refusal);
        assert_eq!(record, record_before);
    }

    #[test]
    fn wire_errors_map_to_the_nearest_domain_refusal() {
        for (field, reason) in [
            ("ctx.domain", RefusalReason::AuthorityDomainMismatch),
            ("ctx.repo", RefusalReason::RepoLogMismatch),
            ("grant", RefusalReason::RepoLogMismatch),
            ("ctx.journal", RefusalReason::LogIdMismatch),
            ("ctx.targetLog", RefusalReason::LogIdMismatch),
            ("ctx.policyEpoch", RefusalReason::AuthorityEraMismatch),
        ] {
            assert_eq!(
                DomainError::from(error(ErrorLabel::ScopeMismatch, field, 0)),
                DomainError::refused(reason)
            );
        }
        for label in [
            ErrorLabel::UnknownRecord,
            ErrorLabel::Truncated,
            ErrorLabel::TrailingBytes,
            ErrorLabel::Malformed,
            ErrorLabel::InvalidValue,
        ] {
            assert_eq!(
                DomainError::from(error(label, "reason", 0)),
                DomainError::refused(RefusalReason::MalformedInput)
            );
        }
        assert_eq!(
            DomainError::from(error(ErrorLabel::NotEnabled, "tag", 0)),
            DomainError::refused(RefusalReason::CapabilityUnavailable)
        );
    }
}
