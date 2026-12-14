//! `repo-binding/v1` wire records (approved wire table 1.20).
//!
//! A repo binding is the inline payload of a `RepoBound` authority-journal
//! event. Its payload is
//!
//! ```text
//! tag(pqvcs/repo-binding/v1) || CTX || D(home) || D(owner)
//! || ID(template) || B(region) || K(cert)
//! ```
//!
//! `U` is a big-endian `u64`, `N` a big-endian `u32`, `B(x)` is `N(len)||x`,
//! `D` is a 16-byte `B`, `K` is a 48-byte `B`, and `ID` is
//! `B("sha384"|"sha512")||B(digest)` with a 48-byte digest for SHA-384 or a
//! 64-byte digest for SHA-512. `CTX` is
//! `D(domain)||D(journal)||B(repo)||D(targetLog)||U(policyEpoch)`. The carrier
//! binds a repository log, so `repo` is never the empty domain-operation
//! encoding: it is exactly the 16 raw repository bytes.
//!
//! The core computes no hashes and does not scan journal state by itself.
//! Decoding therefore takes [`Expect`]: the pinned context, the template payload
//! ID and genesis RegionTag expected by the verifier, and whether the pinned
//! repository or target log was already bound in the event's pre-state. A
//! mismatch is refused before admission. In M4 there is no foreign-home
//! handoff, so `home` must be the authority domain in `CTX`.
//!
//! This module is self-contained. It is only the canonical byte boundary and
//! the profile/status admission gate; signature packages, owner/admin eligibility
//! and certificate lifecycle are verified outside this codec.

#![warn(missing_docs)]

use std::fmt;

use crate::config::ProfileSet;
use crate::error::{DomainError, RefusalReason};

/// Exact record tag, including its terminal NUL (22 bytes).
pub const TAG: &[u8] = b"pqvcs/repo-binding/v1\0";
/// Width of every `D` identifier and of the repository identifier in `CTX`.
pub const CTX_ID_LEN: usize = 16;
/// Width of a `K` value.
pub const K_LEN: usize = 48;
/// Digest width for SHA-384 object IDs.
pub const SHA384_DIGEST_LEN: usize = 48;
/// Digest width for SHA-512 object IDs.
pub const SHA512_DIGEST_LEN: usize = 64;

/// Refusal labels used by this wire format, from table section 3.1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ErrorLabel {
    /// The tag is not exactly `pqvcs/repo-binding/v1\0`.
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
    /// A bound context, home, template or region differs from its pin.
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
                "ctx.domain" | "home" => RefusalReason::AuthorityDomainMismatch,
                "ctx.repo" => RefusalReason::RepoLogMismatch,
                "ctx.journal" | "ctx.targetLog" => RefusalReason::LogIdMismatch,
                "ctx.policyEpoch" => RefusalReason::AuthorityEraMismatch,
                "template" | "region" => RefusalReason::GenesisPinMismatch,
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

/// The record context (`CTX`) pinned to the repository log being bound.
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
/// The uniqueness flags describe the event pre-state, not the state after the
/// binding is admitted. `genesis_template` is the exact genesis template payload
/// ID pinned by the verifier. `genesis_region` is the exact RegionTag carried by
/// genesis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expect {
    /// Expected context.
    pub ctx: Ctx,
    /// Exact genesis template payload ID.
    pub genesis_template: PayloadId,
    /// Exact genesis RegionTag bytes.
    pub genesis_region: Vec<u8>,
    /// Whether the pinned repository was already bound in the pre-state.
    pub repo_already_bound: bool,
    /// Whether the pinned target log was already bound in the pre-state.
    pub target_log_already_bound: bool,
}

/// A decoded `repo-binding/v1` record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoBinding {
    /// Repository context.
    pub ctx: Ctx,
    /// Home authority-domain identifier. M4 admits only the local home, so this
    /// must equal `ctx.domain`.
    pub home: [u8; CTX_ID_LEN],
    /// Owner account identifier.
    pub owner: [u8; CTX_ID_LEN],
    /// Template payload ID named by the binding.
    pub template: PayloadId,
    /// RegionTag bytes, exactly equal to the genesis RegionTag.
    pub region: Vec<u8>,
    /// Certificate payload ID stored at binding creation.
    pub cert: [u8; K_LEN],
}

impl RepoBinding {
    /// Decodes exactly one canonical record against the verifier's pins.
    pub fn decode(bytes: &[u8], expect: &Expect) -> Result<Self, WireError> {
        let mut reader = Reader::new(bytes);
        reader.tag(TAG)?;
        let ctx = decode_ctx(&mut reader, expect)?;

        let home_span = reader.fixed_b(CTX_ID_LEN, "home")?;
        let home = array16(home_span.bytes);
        if home != ctx.domain {
            return Err(WireError::new(
                ErrorLabel::ScopeMismatch,
                "home",
                home_span.content,
            ));
        }

        let owner_span = reader.fixed_b(CTX_ID_LEN, "owner")?;
        let owner = array16(owner_span.bytes);

        let (template, template_at) = decode_payload_id(&mut reader)?;
        if template != expect.genesis_template {
            return Err(WireError::new(
                ErrorLabel::ScopeMismatch,
                "template",
                template_at,
            ));
        }

        let region_span = reader.b("region")?;
        if region_span.bytes != expect.genesis_region {
            return Err(WireError::new(
                ErrorLabel::ScopeMismatch,
                "region",
                region_span.content,
            ));
        }
        let region = region_span.bytes.to_vec();

        let cert_span = reader.fixed_b(K_LEN, "cert")?;
        let cert = array48(cert_span.bytes);
        reader.finish()?;

        Ok(Self {
            ctx,
            home,
            owner,
            template,
            region,
            cert,
        })
    }

    /// Encodes this record in canonical byte form.
    ///
    /// The public digest field makes a wrong width constructible; the encoder
    /// refuses it with the same `Malformed` position the decoder assigns to a
    /// fixed-width digest of the wrong length. A foreign `home` is likewise
    /// refused rather than emitted.
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        let mut out = Vec::new();
        out.extend_from_slice(TAG);
        encode_ctx(&self.ctx, &mut out)?;

        let home_at = put_b(&mut out, &self.home, "home")?;
        if self.home != self.ctx.domain {
            return Err(WireError::new(ErrorLabel::ScopeMismatch, "home", home_at));
        }
        put_b(&mut out, &self.owner, "owner")?;

        put_b(&mut out, self.template.algorithm.name(), "template.alg")?;
        let digest_prefix = out.len();
        if self.template.digest.len() != self.template.algorithm.digest_len() {
            return Err(WireError::new(
                ErrorLabel::Malformed,
                "template.digest",
                digest_prefix,
            ));
        }
        put_b(&mut out, &self.template.digest, "template.digest")?;
        put_b(&mut out, &self.region, "region")?;
        put_b(&mut out, &self.cert, "cert")?;
        Ok(out)
    }

    /// Authoritative core profile/status admission gate.
    ///
    /// This format has no signed header, so there is no signer profile to
    /// compare with `active`. Because table row 1.20 has status `core`, a
    /// canonically encodable record passes this gate independent of which
    /// otherwise valid profile set is active. Context, template, region and
    /// bind-once pins are enforced when bytes are decoded against [`Expect`].
    /// A refusal allocates no state and a repeated call is deterministic.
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
    if expect.repo_already_bound {
        return Err(WireError::new(
            ErrorLabel::InvalidValue,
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
    if expect.target_log_already_bound {
        return Err(WireError::new(
            ErrorLabel::InvalidValue,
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
    let algorithm_span = reader.b("template.alg")?;
    let algorithm = HashAlgorithm::from_name(algorithm_span.bytes).ok_or_else(|| {
        WireError::new(
            ErrorLabel::InvalidValue,
            "template.alg",
            algorithm_span.content,
        )
    })?;
    let digest_span = reader.fixed_b(algorithm.digest_len(), "template.digest")?;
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

fn array48(bytes: &[u8]) -> [u8; K_LEN] {
    let mut out = [0u8; K_LEN];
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
    // Feature: m4-server-core, Property AT-13/AT-C11: repo-binding/v1 wire codec and admission
    use super::*;
    use crate::config::Profile;

    const TAG_LEN: usize = 22;
    const TOTAL_LEN: usize = 279;
    const SHA512_TOTAL_LEN: usize = 295;
    const CTX_DOMAIN_PREFIX: usize = 22;
    const CTX_DOMAIN_CONTENT: usize = 26;
    const CTX_JOURNAL_PREFIX: usize = 42;
    const CTX_JOURNAL_CONTENT: usize = 46;
    const CTX_REPO_PREFIX: usize = 62;
    const CTX_REPO_CONTENT: usize = 66;
    const CTX_TARGET_LOG_PREFIX: usize = 82;
    const CTX_TARGET_LOG_CONTENT: usize = 86;
    const CTX_POLICY_EPOCH_START: usize = 102;
    const CTX_POLICY_EPOCH_AT: usize = 109;
    const HOME_PREFIX: usize = 110;
    const HOME_CONTENT: usize = 114;
    const OWNER_PREFIX: usize = 130;
    const TEMPLATE_ALG_PREFIX: usize = 150;
    const TEMPLATE_ALG_CONTENT: usize = 154;
    const TEMPLATE_DIGEST_PREFIX: usize = 160;
    const TEMPLATE_DIGEST_CONTENT: usize = 164;
    const REGION_PREFIX: usize = 212;
    const REGION_CONTENT: usize = 216;
    const CERT_PREFIX: usize = 227;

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

    fn test_k(fill: u8) -> Vec<u8> {
        test_b(&[fill; K_LEN])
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
            ("tag", b"pqvcs/repo-binding/v1\0".to_vec()),
            ("ctx.domain", test_d(1)),
            ("ctx.journal", test_d(2)),
            ("ctx.repo", test_d(3)),
            ("ctx.targetLog", test_d(4)),
            ("ctx.policyEpoch", test_u(7)),
            ("home", test_d(1)),
            ("owner", test_d(5)),
            ("template.alg", test_b(b"sha384")),
            ("template.digest", test_b(&[9; SHA384_DIGEST_LEN])),
            ("region", test_b(b"test-region")),
            ("cert", test_k(0xce)),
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

    fn template_id() -> PayloadId {
        PayloadId {
            algorithm: HashAlgorithm::Sha384,
            digest: vec![9; SHA384_DIGEST_LEN],
        }
    }

    fn expect() -> Expect {
        Expect {
            ctx: ctx_value(),
            genesis_template: template_id(),
            genesis_region: b"test-region".to_vec(),
            repo_already_bound: false,
            target_log_already_bound: false,
        }
    }

    fn expected_record() -> RepoBinding {
        RepoBinding {
            ctx: ctx_value(),
            home: [1; CTX_ID_LEN],
            owner: [5; CTX_ID_LEN],
            template: template_id(),
            region: b"test-region".to_vec(),
            cert: [0xce; K_LEN],
        }
    }

    fn decode(bytes: &[u8]) -> Result<RepoBinding, WireError> {
        RepoBinding::decode(bytes, &expect())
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

    fn expected_truncation_error(parts: &Parts, cut: usize) -> WireError {
        let mut start = 0usize;
        for (field, bytes) in &parts.0 {
            let end = start + bytes.len();
            if cut < end {
                if *field == "tag" || *field == "ctx.policyEpoch" {
                    return error(ErrorLabel::Truncated, field, cut);
                }
                let content = start + 4;
                if cut < content {
                    return error(ErrorLabel::Truncated, field, cut);
                }
                return error(ErrorLabel::Malformed, field, start);
            }
            start = end;
        }
        panic!("cut {cut} is outside the valid vector");
    }

    #[test]
    fn positive_vector_decodes_and_reencodes_byte_for_byte() {
        let bytes = good_bytes();
        const TAG_HEX: [u8; TAG_LEN] = [
            0x70, 0x71, 0x76, 0x63, 0x73, 0x2f, 0x72, 0x65, 0x70, 0x6f, 0x2d, 0x62, 0x69, 0x6e,
            0x64, 0x69, 0x6e, 0x67, 0x2f, 0x76, 0x31, 0x00,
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
        assert_eq!(
            &bytes[HOME_CONTENT..HOME_CONTENT + CTX_ID_LEN],
            &[1; CTX_ID_LEN]
        );
        assert_eq!(
            &bytes[TEMPLATE_ALG_CONTENT..TEMPLATE_ALG_CONTENT + 6],
            b"sha384"
        );
        assert_eq!(
            &bytes[TEMPLATE_DIGEST_PREFIX..TEMPLATE_DIGEST_PREFIX + 4],
            &48_u32.to_be_bytes()
        );
        assert_eq!(&bytes[REGION_CONTENT..REGION_CONTENT + 11], b"test-region");

        let record = decode(&bytes).unwrap();
        assert_eq!(record, expected_record());
        assert_eq!(record.encode().unwrap(), bytes);
        assert_eq!(
            record.admit(&ProfileSet::singleton(Profile::Strict)),
            Ok(())
        );
    }

    #[test]
    fn sha512_template_id_roundtrips_byte_for_byte() {
        let bytes = good_parts()
            .with("template.alg", test_b(b"sha512"))
            .with("template.digest", test_b(&[0x51; SHA512_DIGEST_LEN]))
            .bytes();
        assert_eq!(bytes.len(), SHA512_TOTAL_LEN);
        let sha512_id = PayloadId {
            algorithm: HashAlgorithm::Sha512,
            digest: vec![0x51; SHA512_DIGEST_LEN],
        };
        let pins = Expect {
            genesis_template: sha512_id.clone(),
            ..expect()
        };
        let record = RepoBinding::decode(&bytes, &pins).unwrap();
        assert_eq!(record.template, sha512_id);
        assert_eq!(record.encode().unwrap(), bytes);
    }

    #[test]
    fn near_miss_tags_are_unknown_record_at_zero() {
        for tag in [
            &b"pqvcs/repo-binding/v2\0"[..],
            b"pqvcs/Repo-binding/v1\0",
            b"pqvcs/repo-binding/v1x",
            b"pqvcs/repo-binding/v9\0",
        ] {
            assert_eq!(tag.len(), TAG_LEN);
            assert_decode_error(
                &with_part("tag", tag.to_vec()),
                ErrorLabel::UnknownRecord,
                "tag",
                0,
            );
        }
        assert_decode_error(
            &with_part("tag", b"pqvcs/repo-binding/v01\0".to_vec()),
            ErrorLabel::UnknownRecord,
            "tag",
            0,
        );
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
    fn second_binding_for_repo_or_log_is_invalid_value() {
        let bytes = good_bytes();
        let repo_pins = Expect {
            repo_already_bound: true,
            ..expect()
        };
        assert_eq!(
            RepoBinding::decode(&bytes, &repo_pins),
            Err(error(
                ErrorLabel::InvalidValue,
                "ctx.repo",
                CTX_REPO_CONTENT
            ))
        );

        let log_pins = Expect {
            target_log_already_bound: true,
            ..expect()
        };
        assert_eq!(
            RepoBinding::decode(&bytes, &log_pins),
            Err(error(
                ErrorLabel::InvalidValue,
                "ctx.targetLog",
                CTX_TARGET_LOG_CONTENT,
            ))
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
    fn home_and_owner_negatives_have_exact_positions() {
        let mut foreign_home = good_bytes();
        foreign_home[HOME_CONTENT] ^= 0x80;
        assert_decode_error(
            &foreign_home,
            ErrorLabel::ScopeMismatch,
            "home",
            HOME_CONTENT,
        );
        assert_decode_error(
            &with_part("home", test_b(&[1; CTX_ID_LEN - 1])),
            ErrorLabel::Malformed,
            "home",
            HOME_PREFIX,
        );
        assert_decode_error(
            &with_part("owner", test_b(&[5; CTX_ID_LEN + 1])),
            ErrorLabel::Malformed,
            "owner",
            OWNER_PREFIX,
        );
    }

    #[test]
    fn template_algorithm_and_digest_negatives_have_exact_positions() {
        for algorithm in [&b"sha256"[..], b"SHA384", b"sha384\0"] {
            assert_decode_error(
                &with_part("template.alg", test_b(algorithm)),
                ErrorLabel::InvalidValue,
                "template.alg",
                TEMPLATE_ALG_CONTENT,
            );
        }

        let mut mismatched = good_bytes();
        mismatched[TEMPLATE_DIGEST_CONTENT] ^= 0x80;
        assert_decode_error(
            &mismatched,
            ErrorLabel::ScopeMismatch,
            "template",
            TEMPLATE_ALG_CONTENT,
        );

        let sha512_foreign = good_parts()
            .with("template.alg", test_b(b"sha512"))
            .with("template.digest", test_b(&[0x51; SHA512_DIGEST_LEN]))
            .bytes();
        assert_decode_error(
            &sha512_foreign,
            ErrorLabel::ScopeMismatch,
            "template",
            TEMPLATE_ALG_CONTENT,
        );

        for width in [SHA384_DIGEST_LEN - 1, SHA384_DIGEST_LEN + 1] {
            assert_decode_error(
                &with_part("template.digest", test_b(&vec![9; width])),
                ErrorLabel::Malformed,
                "template.digest",
                TEMPLATE_DIGEST_PREFIX,
            );
        }

        let mut huge_alg = good_bytes();
        write_u32(&mut huge_alg, TEMPLATE_ALG_PREFIX, u32::MAX);
        assert_decode_error(
            &huge_alg,
            ErrorLabel::Malformed,
            "template.alg",
            TEMPLATE_ALG_PREFIX,
        );
        let mut huge_digest = good_bytes();
        write_u32(&mut huge_digest, TEMPLATE_DIGEST_PREFIX, u32::MAX);
        assert_decode_error(
            &huge_digest,
            ErrorLabel::Malformed,
            "template.digest",
            TEMPLATE_DIGEST_PREFIX,
        );
    }

    #[test]
    fn region_and_cert_negatives_have_exact_positions() {
        let mut wrong_region = good_bytes();
        wrong_region[REGION_CONTENT] ^= 0x80;
        assert_decode_error(
            &wrong_region,
            ErrorLabel::ScopeMismatch,
            "region",
            REGION_CONTENT,
        );
        assert_decode_error(
            &with_part("region", test_b(b"other-region")),
            ErrorLabel::ScopeMismatch,
            "region",
            REGION_CONTENT,
        );

        let mut huge_region = good_bytes();
        write_u32(&mut huge_region, REGION_PREFIX, u32::MAX);
        assert_decode_error(&huge_region, ErrorLabel::Malformed, "region", REGION_PREFIX);

        for width in [K_LEN - 1, K_LEN + 1] {
            assert_decode_error(
                &with_part("cert", test_b(&vec![0xce; width])),
                ErrorLabel::Malformed,
                "cert",
                CERT_PREFIX,
            );
        }
    }

    #[test]
    fn trailing_byte_is_refused_at_first_unconsumed_byte() {
        let mut trailing = good_bytes();
        trailing.push(0);
        assert_decode_error(&trailing, ErrorLabel::TrailingBytes, "trailing", TOTAL_LEN);
    }

    #[test]
    fn every_truncation_length_has_the_exact_prescribed_error() {
        let parts = good_parts();
        let good = parts.bytes();
        for cut in 0..good.len() {
            assert_eq!(
                decode(&good[..cut]),
                Err(expected_truncation_error(&parts, cut)),
                "cut {cut}"
            );
        }
    }

    #[test]
    fn huge_lengths_are_refused_before_allocation() {
        let mut tiny = b"pqvcs/repo-binding/v1\0".to_vec();
        tiny.extend_from_slice(&u32::MAX.to_be_bytes());
        assert_decode_error(
            &tiny,
            ErrorLabel::Malformed,
            "ctx.domain",
            CTX_DOMAIN_PREFIX,
        );

        for (at, field) in [
            (CTX_DOMAIN_PREFIX, "ctx.domain"),
            (CTX_JOURNAL_PREFIX, "ctx.journal"),
            (CTX_REPO_PREFIX, "ctx.repo"),
            (CTX_TARGET_LOG_PREFIX, "ctx.targetLog"),
            (HOME_PREFIX, "home"),
            (OWNER_PREFIX, "owner"),
            (TEMPLATE_ALG_PREFIX, "template.alg"),
            (TEMPLATE_DIGEST_PREFIX, "template.digest"),
            (REGION_PREFIX, "region"),
            (CERT_PREFIX, "cert"),
        ] {
            let mut bad = good_bytes();
            write_u32(&mut bad, at, u32::MAX);
            assert_decode_error(&bad, ErrorLabel::Malformed, field, at);
        }
    }

    #[test]
    fn encoder_and_admission_refuse_a_bad_digest_width() {
        let active = ProfileSet::singleton(Profile::Strict);
        let mut record = expected_record();
        record.template.digest = vec![9; SHA384_DIGEST_LEN - 1];
        let refusal = error(
            ErrorLabel::Malformed,
            "template.digest",
            TEMPLATE_DIGEST_PREFIX,
        );
        assert_eq!(record.encode(), Err(refusal.clone()));
        assert_eq!(record.admit(&active), Err(refusal.clone()));
        assert_eq!(record.admit(&active), Err(refusal));
    }

    #[test]
    fn encoder_and_admission_refuse_a_foreign_home() {
        let active = ProfileSet::singleton(Profile::Strict);
        let mut record = expected_record();
        record.home = [8; CTX_ID_LEN];
        let refusal = error(ErrorLabel::ScopeMismatch, "home", HOME_CONTENT);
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
        bad[REGION_CONTENT] ^= 0x80;
        let bad_before = bad.clone();
        let first_error = decode(&bad).unwrap_err();
        let second_error = decode(&bad).unwrap_err();
        assert_eq!(first_error, second_error);
        assert_eq!(bad, bad_before);

        let mut record = expected_record();
        record.template.digest = vec![9; SHA384_DIGEST_LEN - 1];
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
            ("home", RefusalReason::AuthorityDomainMismatch),
            ("ctx.repo", RefusalReason::RepoLogMismatch),
            ("ctx.journal", RefusalReason::LogIdMismatch),
            ("ctx.targetLog", RefusalReason::LogIdMismatch),
            ("ctx.policyEpoch", RefusalReason::AuthorityEraMismatch),
            ("template", RefusalReason::GenesisPinMismatch),
            ("region", RefusalReason::GenesisPinMismatch),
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
                DomainError::from(error(label, "cert", 0)),
                DomainError::refused(RefusalReason::MalformedInput)
            );
        }
        assert_eq!(
            DomainError::from(error(ErrorLabel::NotEnabled, "tag", 0)),
            DomainError::refused(RefusalReason::CapabilityUnavailable)
        );
    }
}
