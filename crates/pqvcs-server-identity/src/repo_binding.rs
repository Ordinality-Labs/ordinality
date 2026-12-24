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

use crate::field_wire::{encode_repo_ctx, put_b, FieldWireError, Reader};
use pqvcs_server_foundation::config::ProfileSet;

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

/// The record context (`CTX`) pinned to the repository log being bound.
pub use crate::field_wire::RepoCtx as Ctx;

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
        encode_repo_ctx(&self.ctx, &mut out, false)?;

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
