//! `delegation/v2` wire records (approved wire table 1.18).
//!
//! A delegation is the core record placed in a repository log before the first
//! agent action. Its signed payload is
//!
//! ```text
//! tag(pqvcs/delegation/v2) || SH || CTX || B(delegator) || B(agentAlg)
//! || B(agentPublic) || B(workloadID) || B(runID) || L(scope)
//! || U(notBeforeMs) || U(expiryMs) || U(maxFiles) || U(maxDeletes)
//! || U(maxBytes) || U(maxOperations) || L(B(denyPattern))
//! ```
//!
//! `U` is a big-endian `u64`, `N` a big-endian `u32`, `B(x)` is `N(len)||x`,
//! `D` is a 16-byte `B`, and `SH` is
//! `B(profile)||B(algorithm)||L(B(48-byte component Key_ID))`. `CTX` is
//! `D(domain)||D(journal)||B(repo)||D(targetLog)||U(policyEpoch)`. Lists are
//! sorted by their encoded bytes and unique unless the primitive definition
//! states another order. The signed header's component Key_ID list is the
//! exception stated by the signed-header rule: a composite key is ML-DSA-87
//! first, then ECDSA P-384.
//!
//! This module is self-contained and computes no hashes or signatures. It is
//! only the canonical byte boundary and authoritative core admission gate.

#![warn(missing_docs)]

use std::cmp::Ordering;

use crate::field_wire::{
    decode_signed_header, encode_repo_ctx, encode_signed_header, put_b_bounded as put_b,
    put_list_count, put_u_bounded as put_u, FieldWireError, Reader, SignedHeaderPolicy,
};
use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::rec_codec::MAX_RECORD_BYTES;

fn device_stem_reserved(stem: &[u8]) -> bool {
    let upper = stem.to_ascii_uppercase();
    if matches!(upper.as_slice(), b"CON" | b"PRN" | b"AUX" | b"NUL") {
        return true;
    }
    match upper.as_slice() {
        [b'C', b'O', b'M', digit] | [b'L', b'P', b'T', digit] => matches!(digit, b'1'..=b'9'),
        _ => false,
    }
}

fn valid_guard_segment(segment: &[u8], pattern: bool) -> bool {
    if segment.is_empty() || segment.len() > 255 || segment.ends_with(b".") {
        return false;
    }
    if segment.windows(2).any(|pair| pair == b"**") && segment != b"**" {
        return false;
    }
    if segment == b"**" {
        return pattern;
    }
    if segment.eq_ignore_ascii_case(b".git") || segment.eq_ignore_ascii_case(b".ord") {
        return false;
    }
    let byte_ok = |byte: &u8| {
        byte.is_ascii_alphanumeric()
            || matches!(byte, b'.' | b'_' | b'-')
            || (pattern && matches!(byte, b'*' | b'?'))
    };
    if !segment.iter().all(byte_ok) {
        return false;
    }
    let stem = segment
        .split(|byte| *byte == b'.')
        .next()
        .unwrap_or(segment);
    !device_stem_reserved(stem)
}

/// New-M4 path or path-pattern admission grammar. Matching remains byte-wise
/// and case-sensitive, while admission rejects reserved/non-portable names.
pub fn valid_guard_path(path: &[u8], pattern: bool) -> bool {
    if path.is_empty() || path.len() > 4_096 {
        return false;
    }
    path.split(|byte| *byte == b'/')
        .all(|segment| valid_guard_segment(segment, pattern))
}

/// Exact record tag, including its terminal NUL (20 bytes).
pub const TAG: &[u8] = b"pqvcs/delegation/v2\0";
/// Largest delegation window in milliseconds: exactly seven days.
pub const MAX_WINDOW_MS: u64 = 604_800_000;
/// Length of a repository identifier inside this record's `CTX` and scopes.
pub const REPO_ID_LEN: usize = 16;
/// Length of a Key_ID in bytes.
pub const KEY_ID_LEN: usize = 48;

#[doc(hidden)]
pub const SH_PROFILE_CONTENT_OFFSET: usize = 24;
const MIN_SCOPE_LEN: usize = 12;
const MIN_B_ITEM_LEN: usize = 4;
const MIN_U_ITEM_LEN: usize = 8;
const ATTEMPT_WORKLOAD_HEX_LEN: usize = 32;
const SIGNED_HEADER_POLICY: SignedHeaderPolicy = SignedHeaderPolicy {
    bounded: true,
    reject_adjacent_duplicate_key_ids: false,
};

/// Refusal labels used by this wire format, from table section 3.1.
pub use crate::field_wire::BaseErrorLabel as ErrorLabel;

/// A wire refusal with the table field name and decisive byte offset.
pub type WireError = FieldWireError<ErrorLabel>;

/// Signature algorithms that may be named in a signed header or agent key.
pub use crate::field_wire::{SignatureAlgorithm, SignedHeader};

/// The record context (`CTX`) pinned to the grant's repository.
pub use crate::field_wire::RepoCtx as Ctx;

/// Verifier pins supplied to decoding.
///
/// The complete context is the pin because `delegation/v2` binds exactly the
/// context of the repository for which the grant is admitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Expect {
    /// Expected context.
    pub ctx: Ctx,
}

/// The agent's typed public key as carried by the record.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct AgentKey {
    /// Public-key algorithm binding.
    pub algorithm: SignatureAlgorithm,
    /// Public key bytes. This boundary treats the bytes as opaque; cryptographic
    /// validation belongs to the key verifier.
    pub public: Vec<u8>,
}

/// Delegation action discriminants 1 through 10.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ActionType {
    /// 1: land a change.
    Land,
    /// 2: review.
    Review,
    /// 3: approval; forbidden in a core delegation.
    Approval,
    /// 4: permission change; forbidden in a core delegation.
    PermissionChange,
    /// 5: agent run start.
    AgentRunStart,
    /// 6: redaction.
    Redaction,
    /// 7: undo.
    Undo,
    /// 8: quarantine decision; forbidden in a core delegation.
    QuarantineDecision,
    /// 9: attestation.
    Attestation,
    /// 10: key change; forbidden in a core delegation.
    KeyChange,
}

impl ActionType {
    /// Wire discriminant.
    pub const fn code(self) -> u64 {
        match self {
            Self::Land => 1,
            Self::Review => 2,
            Self::Approval => 3,
            Self::PermissionChange => 4,
            Self::AgentRunStart => 5,
            Self::Redaction => 6,
            Self::Undo => 7,
            Self::QuarantineDecision => 8,
            Self::Attestation => 9,
            Self::KeyChange => 10,
        }
    }

    fn from_code(code: u64) -> Option<Self> {
        Some(match code {
            1 => Self::Land,
            2 => Self::Review,
            3 => Self::Approval,
            4 => Self::PermissionChange,
            5 => Self::AgentRunStart,
            6 => Self::Redaction,
            7 => Self::Undo,
            8 => Self::QuarantineDecision,
            9 => Self::Attestation,
            10 => Self::KeyChange,
            _ => return None,
        })
    }

    const fn core_allowed(self) -> bool {
        matches!(
            self,
            Self::Land
                | Self::Review
                | Self::AgentRunStart
                | Self::Redaction
                | Self::Undo
                | Self::Attestation
        )
    }
}

/// The single repository scope carried by a core `delegation/v2` record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegationScope {
    /// Raw 16-byte repository identifier, equal to `CTX.repo`.
    pub repo_id: [u8; REPO_ID_LEN],
    /// Path patterns in canonical encoded-byte order, with no duplicates.
    pub path_patterns: Vec<Vec<u8>>,
    /// Permitted action types in canonical ascending wire order, with no duplicates.
    pub action_types: Vec<ActionType>,
}

/// A decoded `delegation/v2` record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegationV2 {
    /// Signed header of the human delegator.
    pub signed_header: SignedHeader,
    /// Repository context.
    pub ctx: Ctx,
    /// Delegator's 48-byte Key_ID.
    pub delegator: [u8; KEY_ID_LEN],
    /// Agent public key whose profile equals the signed-header profile.
    pub agent_key: AgentKey,
    /// Workload identifier: `local:agent` or `attempt:` plus 32 lowercase hex digits.
    pub workload_id: Vec<u8>,
    /// Opaque run identifier.
    pub run_id: Vec<u8>,
    /// Exactly one repository scope.
    pub scopes: Vec<DelegationScope>,
    /// Start of the validity window in milliseconds since the Unix epoch.
    pub not_before_ms: u64,
    /// End of the validity window in milliseconds since the Unix epoch.
    pub expiry_ms: u64,
    /// File-count budget; zero means no additional allowance is specified.
    pub max_files: u64,
    /// Delete-count budget; zero means no additional allowance is specified.
    pub max_deletes: u64,
    /// Byte budget; zero means no additional allowance is specified.
    pub max_bytes: u64,
    /// Operation-count budget; zero means no additional allowance is specified.
    pub max_operations: u64,
    /// Deny patterns in canonical encoded-byte order, with no duplicates.
    pub deny_patterns: Vec<Vec<u8>>,
}

impl DelegationV2 {
    /// Decodes exactly one canonical record against the verifier's context pin.
    pub fn decode(bytes: &[u8], expect: &Expect) -> Result<Self, WireError> {
        if bytes.len() > MAX_RECORD_BYTES {
            return Err(WireError::new(ErrorLabel::Malformed, "record", 0));
        }
        let mut reader = Reader::new(bytes);
        reader.tag(TAG)?;
        let signed_header = decode_signed_header(&mut reader, SIGNED_HEADER_POLICY)?;
        let ctx = decode_ctx(&mut reader, expect)?;
        let delegator_span = reader.fixed_b(KEY_ID_LEN, "delegator")?;
        let delegator = array48(delegator_span.bytes);

        let agent_alg_span = reader.b("agentKey.alg")?;
        let agent_algorithm =
            SignatureAlgorithm::from_id(agent_alg_span.bytes).ok_or_else(|| {
                WireError::new(
                    ErrorLabel::InvalidValue,
                    "agentKey.alg",
                    agent_alg_span.content,
                )
            })?;
        if agent_algorithm.profile() != signed_header.profile {
            return Err(WireError::new(
                ErrorLabel::InvalidValue,
                "agentKey.alg",
                agent_alg_span.content,
            ));
        }
        let agent_public = reader.b("agentKey.public")?.bytes.to_vec();

        let workload_span = reader.b("workloadID")?;
        if !valid_workload_id(workload_span.bytes) {
            return Err(WireError::new(
                ErrorLabel::InvalidValue,
                "workloadID",
                workload_span.content,
            ));
        }
        let workload_id = workload_span.bytes.to_vec();
        let run_id = reader.b("runID")?.bytes.to_vec();

        let (scope_count, scope_count_at) = reader.count_bounded(MIN_SCOPE_LEN, "scopes")?;
        if scope_count != 1 {
            return Err(WireError::new(
                ErrorLabel::ScopeMismatch,
                "scopes",
                scope_count_at,
            ));
        }
        let mut scopes = Vec::with_capacity(scope_count);
        for _ in 0..scope_count {
            let repo_span = reader.fixed_b(REPO_ID_LEN, "scope.repoID")?;
            let repo_id = array16(repo_span.bytes);
            if repo_id != ctx.repo {
                return Err(WireError::new(
                    ErrorLabel::ScopeMismatch,
                    "scope.repoID",
                    repo_span.content,
                ));
            }

            let (path_count, _) = reader.count_bounded(MIN_B_ITEM_LEN, "scope.pathPatterns")?;
            let mut path_patterns = Vec::with_capacity(path_count);
            let mut previous_path: Option<&[u8]> = None;
            for _ in 0..path_count {
                let path_span = reader.b("scope.pathPattern")?;
                if let Some(previous) = previous_path {
                    if compare_encoded_b(previous, path_span.bytes) != Ordering::Less {
                        return Err(WireError::new(
                            ErrorLabel::InvalidValue,
                            "scope.pathPattern",
                            path_span.content,
                        ));
                    }
                }
                previous_path = Some(path_span.bytes);
                path_patterns.push(path_span.bytes.to_vec());
            }

            let (action_count, _) = reader.count_bounded(MIN_U_ITEM_LEN, "scope.actionTypes")?;
            let mut action_types = Vec::with_capacity(action_count);
            let mut previous_action: Option<u64> = None;
            for _ in 0..action_count {
                let (code, action_at) = reader.u("scope.actionType")?;
                let action = ActionType::from_code(code).ok_or_else(|| {
                    WireError::new(ErrorLabel::InvalidValue, "scope.actionType", action_at)
                })?;
                if previous_action.is_some_and(|previous| previous >= code) {
                    return Err(WireError::new(
                        ErrorLabel::InvalidValue,
                        "scope.actionType",
                        action_at,
                    ));
                }
                previous_action = Some(code);
                action_types.push(action);
            }

            scopes.push(DelegationScope {
                repo_id,
                path_patterns,
                action_types,
            });
        }

        let (not_before_ms, not_before_at) = reader.u("notBeforeMs")?;
        let (expiry_ms, _) = reader.u("expiryMs")?;
        if !valid_window(not_before_ms, expiry_ms) {
            return Err(WireError::new(
                ErrorLabel::InvalidValue,
                "notBeforeMs",
                not_before_at,
            ));
        }

        let (max_files, _) = reader.u("maxFiles")?;
        let (max_deletes, _) = reader.u("maxDeletes")?;
        let (max_bytes, _) = reader.u("maxBytes")?;
        let (max_operations, _) = reader.u("maxOperations")?;

        let (deny_count, _) = reader.count_bounded(MIN_B_ITEM_LEN, "denyPatterns")?;
        let mut deny_patterns = Vec::with_capacity(deny_count);
        let mut previous_deny: Option<&[u8]> = None;
        for _ in 0..deny_count {
            let deny_span = reader.b("denyPattern")?;
            if !valid_guard_path(deny_span.bytes, true) {
                return Err(WireError::new(
                    ErrorLabel::InvalidValue,
                    "denyPattern",
                    deny_span.content,
                ));
            }
            if let Some(previous) = previous_deny {
                if compare_encoded_b(previous, deny_span.bytes) != Ordering::Less {
                    return Err(WireError::new(
                        ErrorLabel::InvalidValue,
                        "denyPattern",
                        deny_span.content,
                    ));
                }
            }
            previous_deny = Some(deny_span.bytes);
            deny_patterns.push(deny_span.bytes.to_vec());
        }
        reader.finish()?;

        Ok(Self {
            signed_header,
            ctx,
            delegator,
            agent_key: AgentKey {
                algorithm: agent_algorithm,
                public: agent_public,
            },
            workload_id,
            run_id,
            scopes,
            not_before_ms,
            expiry_ms,
            max_files,
            max_deletes,
            max_bytes,
            max_operations,
            deny_patterns,
        })
    }

    /// Encodes this record in canonical byte form.
    ///
    /// The public fields make non-canonical values constructible; this encoder
    /// refuses them rather than emitting bytes the decoder would not accept.
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        self.encode_impl(false)
    }

    fn encode_impl(&self, refuse_forbidden: bool) -> Result<Vec<u8>, WireError> {
        let mut out = Vec::new();
        out.extend_from_slice(TAG);
        encode_signed_header(&self.signed_header, &mut out, SIGNED_HEADER_POLICY)?;
        encode_repo_ctx(&self.ctx, &mut out, true)?;
        put_b(&mut out, &self.delegator, "delegator")?;

        let agent_alg_at = put_b(&mut out, self.agent_key.algorithm.id(), "agentKey.alg")?;
        if self.agent_key.algorithm.profile() != self.signed_header.profile {
            return Err(WireError::new(
                ErrorLabel::InvalidValue,
                "agentKey.alg",
                agent_alg_at,
            ));
        }
        put_b(&mut out, &self.agent_key.public, "agentKey.public")?;

        let workload_at = put_b(&mut out, &self.workload_id, "workloadID")?;
        if !valid_workload_id(&self.workload_id) {
            return Err(WireError::new(
                ErrorLabel::InvalidValue,
                "workloadID",
                workload_at,
            ));
        }
        put_b(&mut out, &self.run_id, "runID")?;

        let scopes_count_at = out.len();
        if self.scopes.len() != 1 {
            return Err(WireError::new(
                ErrorLabel::ScopeMismatch,
                "scopes",
                scopes_count_at,
            ));
        }
        put_list_count(&mut out, self.scopes.len(), "scopes")?;
        if let Some(scope) = self.scopes.first() {
            let repo_at = put_b(&mut out, &scope.repo_id, "scope.repoID")?;
            if scope.repo_id != self.ctx.repo {
                return Err(WireError::new(
                    ErrorLabel::ScopeMismatch,
                    "scope.repoID",
                    repo_at,
                ));
            }

            put_list_count(&mut out, scope.path_patterns.len(), "scope.pathPatterns")?;
            let mut previous_path: Option<&[u8]> = None;
            for pattern in &scope.path_patterns {
                let path_at = put_b(&mut out, pattern, "scope.pathPattern")?;
                if let Some(previous) = previous_path {
                    if compare_encoded_b(previous, pattern) != Ordering::Less {
                        return Err(WireError::new(
                            ErrorLabel::InvalidValue,
                            "scope.pathPattern",
                            path_at,
                        ));
                    }
                }
                previous_path = Some(pattern);
            }

            put_list_count(&mut out, scope.action_types.len(), "scope.actionTypes")?;
            let mut previous_action: Option<u64> = None;
            for action in &scope.action_types {
                let action_start = out.len();
                put_u(&mut out, action.code())?;
                let action_at = action_start.saturating_add(7);
                if refuse_forbidden && !action.core_allowed() {
                    return Err(WireError::new(
                        ErrorLabel::InvalidValue,
                        "scope.actionType",
                        action_at,
                    ));
                }
                if previous_action.is_some_and(|previous| previous >= action.code()) {
                    return Err(WireError::new(
                        ErrorLabel::InvalidValue,
                        "scope.actionType",
                        action_at,
                    ));
                }
                previous_action = Some(action.code());
            }
        }

        let not_before_start = out.len();
        put_u(&mut out, self.not_before_ms)?;
        let not_before_at = not_before_start.saturating_add(7);
        put_u(&mut out, self.expiry_ms)?;
        if !valid_window(self.not_before_ms, self.expiry_ms) {
            return Err(WireError::new(
                ErrorLabel::InvalidValue,
                "notBeforeMs",
                not_before_at,
            ));
        }

        put_u(&mut out, self.max_files)?;
        put_u(&mut out, self.max_deletes)?;
        put_u(&mut out, self.max_bytes)?;
        put_u(&mut out, self.max_operations)?;

        let deny_count_at = out.len();
        put_list_count(&mut out, self.deny_patterns.len(), "denyPatterns")?;
        let mut previous_deny: Option<&[u8]> = None;
        for pattern in &self.deny_patterns {
            let deny_at = put_b(&mut out, pattern, "denyPattern")?;
            if !valid_guard_path(pattern, true) {
                return Err(WireError::new(
                    ErrorLabel::InvalidValue,
                    "denyPattern",
                    deny_at,
                ));
            }
            if let Some(previous) = previous_deny {
                if compare_encoded_b(previous, pattern) != Ordering::Less {
                    return Err(WireError::new(
                        ErrorLabel::InvalidValue,
                        "denyPattern",
                        deny_at,
                    ));
                }
            }
            previous_deny = Some(pattern);
        }
        if out.len() > MAX_RECORD_BYTES {
            return Err(WireError::new(
                ErrorLabel::Malformed,
                "record",
                deny_count_at,
            ));
        }
        Ok(out)
    }

    /// Authoritative core admission gate.
    ///
    /// An inactive signed-header profile is refused with `NotEnabled` before
    /// any other admission decision. Because this format has status `core`, a
    /// canonical record under an active profile may be admitted. The encoder
    /// pass also re-applies the issue/replay restrictions to manually built
    /// records: forbidden decision verbs are never admitted, while budget and
    /// deny fields must remain canonical so the closed-run guard can enforce
    /// them against the actual result delta.
    pub fn admit(&self, active: &ProfileSet) -> Result<(), WireError> {
        if !active.contains(self.signed_header.profile) {
            return Err(WireError::new(
                ErrorLabel::NotEnabled,
                "sh.profile",
                SH_PROFILE_CONTENT_OFFSET,
            ));
        }
        self.encode_impl(true).map(|_| ())
    }
}

fn valid_window(not_before_ms: u64, expiry_ms: u64) -> bool {
    expiry_ms
        .checked_sub(not_before_ms)
        .is_some_and(|window| window > 0 && window <= MAX_WINDOW_MS)
}

#[doc(hidden)]
pub fn valid_workload_id(bytes: &[u8]) -> bool {
    if bytes == b"local:agent" {
        return true;
    }
    let Some(hex) = bytes.strip_prefix(b"attempt:") else {
        return false;
    };
    hex.len() == ATTEMPT_WORKLOAD_HEX_LEN
        && hex
            .iter()
            .all(|byte| byte.is_ascii_digit() | matches!(byte, b'a'..=b'f'))
}

fn compare_encoded_b(left: &[u8], right: &[u8]) -> Ordering {
    left.len().cmp(&right.len()).then_with(|| left.cmp(right))
}

fn decode_ctx(reader: &mut Reader<'_>, expect: &Expect) -> Result<Ctx, WireError> {
    let domain_span = reader.fixed_b(REPO_ID_LEN, "ctx.domain")?;
    let domain = array16(domain_span.bytes);
    if domain != expect.ctx.domain {
        return Err(WireError::new(
            ErrorLabel::ScopeMismatch,
            "ctx.domain",
            domain_span.content,
        ));
    }

    let journal_span = reader.fixed_b(REPO_ID_LEN, "ctx.journal")?;
    let journal = array16(journal_span.bytes);
    if journal != expect.ctx.journal {
        return Err(WireError::new(
            ErrorLabel::ScopeMismatch,
            "ctx.journal",
            journal_span.content,
        ));
    }

    let repo_span = reader.fixed_b(REPO_ID_LEN, "ctx.repo")?;
    let repo = array16(repo_span.bytes);
    if repo != expect.ctx.repo {
        return Err(WireError::new(
            ErrorLabel::ScopeMismatch,
            "ctx.repo",
            repo_span.content,
        ));
    }

    let target_log_span = reader.fixed_b(REPO_ID_LEN, "ctx.targetLog")?;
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

fn array16(bytes: &[u8]) -> [u8; REPO_ID_LEN] {
    let mut out = [0u8; REPO_ID_LEN];
    out.copy_from_slice(bytes);
    out
}

fn array48(bytes: &[u8]) -> [u8; KEY_ID_LEN] {
    let mut out = [0u8; KEY_ID_LEN];
    out.copy_from_slice(bytes);
    out
}
