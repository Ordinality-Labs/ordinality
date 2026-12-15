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
use std::fmt;

use crate::config::{Profile, ProfileSet};
use crate::error::{DomainError, RefusalReason};
use crate::rec_codec::{MAX_LIST_ITEMS, MAX_RECORD_BYTES};
use crate::run_delegation_guard::valid_guard_path;

/// Exact record tag, including its terminal NUL (20 bytes).
pub const TAG: &[u8] = b"pqvcs/delegation/v2\0";
/// Largest delegation window in milliseconds: exactly seven days.
pub const MAX_WINDOW_MS: u64 = 604_800_000;
/// Length of a repository identifier inside this record's `CTX` and scopes.
pub const REPO_ID_LEN: usize = 16;
/// Length of a Key_ID in bytes.
pub const KEY_ID_LEN: usize = 48;

const PROFILE_DEFAULT_ID: &[u8] = b"pqvcs-profile-default-v1";
const PROFILE_STRICT_ID: &[u8] = b"pqvcs-profile-strict-v1";
const SH_PROFILE_CONTENT_OFFSET: usize = 24;
const MIN_SCOPE_LEN: usize = 12;
const MIN_B_ITEM_LEN: usize = 4;
const MIN_U_ITEM_LEN: usize = 8;
const MIN_KEY_ID_ITEM_LEN: usize = 52;
const ATTEMPT_WORKLOAD_HEX_LEN: usize = 32;

/// Refusal labels used by this wire format, from table section 3.1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ErrorLabel {
    /// The tag is not exactly `pqvcs/delegation/v2\0`.
    UnknownRecord,
    /// The record's signed-header profile is not active.
    NotEnabled,
    /// Input ends inside a fixed-width scalar or length prefix.
    Truncated,
    /// Bytes remain after the final field.
    TrailingBytes,
    /// A length or count exceeds the remaining input or a stated bound.
    Malformed,
    /// A value is outside its closed set, range or canonical form.
    InvalidValue,
    /// A bound context or repository identifier differs from its pin.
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
                "ctx.repo" | "scope.repoID" => RefusalReason::RepoLogMismatch,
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

/// Signature algorithms that may be named in a signed header or agent key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SignatureAlgorithm {
    /// Pure ML-DSA-87, the strict-profile algorithm (`ML-DSA-87`).
    MlDsa87,
    /// RFC 10073 composite ML-DSA-87 + ECDSA P-384 algorithm.
    CompositeMlDsa87EcdsaP384,
    /// Interim empty-context composite ML-DSA-87 + ECDSA P-384 algorithm.
    InterimMlDsa87EcdsaP384,
}

impl SignatureAlgorithm {
    /// ASCII algorithm identifier on the wire.
    pub const fn id(self) -> &'static [u8] {
        match self {
            Self::MlDsa87 => b"ML-DSA-87",
            Self::CompositeMlDsa87EcdsaP384 => b"id-MLDSA87-ECDSA-P384-SHA512",
            Self::InterimMlDsa87EcdsaP384 => b"pqvcs-interim-MLDSA87-ECDSA-P384-SHA512",
        }
    }

    /// Profile this algorithm belongs to.
    pub const fn profile(self) -> Profile {
        match self {
            Self::MlDsa87 => Profile::Strict,
            Self::CompositeMlDsa87EcdsaP384 | Self::InterimMlDsa87EcdsaP384 => Profile::Default,
        }
    }

    fn from_id(id: &[u8]) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|algorithm| algorithm.id() == id)
    }

    const ALL: [Self; 3] = [
        Self::MlDsa87,
        Self::CompositeMlDsa87EcdsaP384,
        Self::InterimMlDsa87EcdsaP384,
    ];
}

/// A validated signed header (`SH`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedHeader {
    /// Profile named by H2.
    pub profile: Profile,
    /// Signature algorithm named by H3.
    pub algorithm: SignatureAlgorithm,
    /// Component Key_IDs: one for strict ML-DSA-87, exactly two for composite.
    pub key_ids: Vec<[u8; KEY_ID_LEN]>,
}

/// The record context (`CTX`) pinned to the grant's repository.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Ctx {
    /// Authority domain identifier.
    pub domain: [u8; REPO_ID_LEN],
    /// Domain journal identifier.
    pub journal: [u8; REPO_ID_LEN],
    /// Raw 16-byte repository identifier.
    pub repo: [u8; REPO_ID_LEN],
    /// Target log identifier.
    pub target_log: [u8; REPO_ID_LEN],
    /// Policy epoch.
    pub policy_epoch: u64,
}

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
        let signed_header = decode_signed_header(&mut reader)?;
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

        let (scope_count, scope_count_at) = reader.count(MIN_SCOPE_LEN, "scopes")?;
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

            let (path_count, _) = reader.count(MIN_B_ITEM_LEN, "scope.pathPatterns")?;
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

            let (action_count, _) = reader.count(MIN_U_ITEM_LEN, "scope.actionTypes")?;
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

        let (deny_count, _) = reader.count(MIN_B_ITEM_LEN, "denyPatterns")?;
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
        encode_signed_header(&self.signed_header, &mut out)?;
        encode_ctx(&self.ctx, &mut out)?;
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

pub(crate) fn valid_workload_id(bytes: &[u8]) -> bool {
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

fn decode_signed_header(reader: &mut Reader<'_>) -> Result<SignedHeader, WireError> {
    let profile_span = reader.b("sh.profile")?;
    let profile = profile_from_id(profile_span.bytes).ok_or_else(|| {
        WireError::new(ErrorLabel::InvalidValue, "sh.profile", profile_span.content)
    })?;

    let algorithm_span = reader.b("sh.algorithm")?;
    let algorithm = SignatureAlgorithm::from_id(algorithm_span.bytes).ok_or_else(|| {
        WireError::new(
            ErrorLabel::InvalidValue,
            "sh.algorithm",
            algorithm_span.content,
        )
    })?;
    if algorithm.profile() != profile {
        return Err(WireError::new(
            ErrorLabel::InvalidValue,
            "sh.algorithm",
            algorithm_span.content,
        ));
    }

    let (count, count_at) = reader.count(MIN_KEY_ID_ITEM_LEN, "sh.keyIDs")?;
    let expected_count = match profile {
        Profile::Strict => 1,
        Profile::Default => 2,
    };
    if count != expected_count {
        return Err(WireError::new(
            ErrorLabel::InvalidValue,
            "sh.keyIDs",
            count_at,
        ));
    }
    let mut key_ids = Vec::with_capacity(count);
    for _ in 0..count {
        let key_span = reader.fixed_b(KEY_ID_LEN, "sh.keyID")?;
        key_ids.push(array48(key_span.bytes));
    }
    Ok(SignedHeader {
        profile,
        algorithm,
        key_ids,
    })
}

fn encode_signed_header(header: &SignedHeader, out: &mut Vec<u8>) -> Result<(), WireError> {
    let profile_id = match header.profile {
        Profile::Default => PROFILE_DEFAULT_ID,
        Profile::Strict => PROFILE_STRICT_ID,
    };
    put_b(out, profile_id, "sh.profile")?;
    let algorithm_at = put_b(out, header.algorithm.id(), "sh.algorithm")?;
    if header.algorithm.profile() != header.profile {
        return Err(WireError::new(
            ErrorLabel::InvalidValue,
            "sh.algorithm",
            algorithm_at,
        ));
    }
    let count_at = out.len();
    let expected_count = match header.profile {
        Profile::Strict => 1,
        Profile::Default => 2,
    };
    if header.key_ids.len() != expected_count {
        return Err(WireError::new(
            ErrorLabel::InvalidValue,
            "sh.keyIDs",
            count_at,
        ));
    }
    put_list_count(out, header.key_ids.len(), "sh.keyIDs")?;
    for key_id in &header.key_ids {
        put_b(out, key_id, "sh.keyID")?;
    }
    Ok(())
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

fn encode_ctx(ctx: &Ctx, out: &mut Vec<u8>) -> Result<(), WireError> {
    put_b(out, &ctx.domain, "ctx.domain")?;
    put_b(out, &ctx.journal, "ctx.journal")?;
    put_b(out, &ctx.repo, "ctx.repo")?;
    put_b(out, &ctx.target_log, "ctx.targetLog")?;
    put_u(out, ctx.policy_epoch)?;
    Ok(())
}

fn profile_from_id(id: &[u8]) -> Option<Profile> {
    if id == PROFILE_DEFAULT_ID {
        Some(Profile::Default)
    } else if id == PROFILE_STRICT_ID {
        Some(Profile::Strict)
    } else {
        None
    }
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

fn ensure_record_room(out: &[u8], additional: usize, field: &'static str) -> Result<(), WireError> {
    out.len()
        .checked_add(additional)
        .filter(|end| *end <= MAX_RECORD_BYTES)
        .ok_or_else(|| WireError::new(ErrorLabel::Malformed, field, out.len()))?;
    Ok(())
}

fn put_u(out: &mut Vec<u8>, value: u64) -> Result<(), WireError> {
    ensure_record_room(out, 8, "record")?;
    out.extend_from_slice(&value.to_be_bytes());
    Ok(())
}

fn put_list_count(out: &mut Vec<u8>, count: usize, field: &'static str) -> Result<(), WireError> {
    if count > MAX_LIST_ITEMS {
        return Err(WireError::new(ErrorLabel::Malformed, field, out.len()));
    }
    put_n(out, count, field)
}

fn put_n(out: &mut Vec<u8>, len: usize, field: &'static str) -> Result<(), WireError> {
    let at = out.len();
    ensure_record_room(out, 4, field)?;
    let len = u32::try_from(len).map_err(|_| WireError::new(ErrorLabel::Malformed, field, at))?;
    out.extend_from_slice(&len.to_be_bytes());
    Ok(())
}

fn put_b(out: &mut Vec<u8>, bytes: &[u8], field: &'static str) -> Result<usize, WireError> {
    ensure_record_room(out, 4, field)?;
    let end = out
        .len()
        .checked_add(4)
        .and_then(|end| end.checked_add(bytes.len()))
        .filter(|end| *end <= MAX_RECORD_BYTES)
        .ok_or_else(|| WireError::new(ErrorLabel::Malformed, field, out.len()))?;
    let _ = end;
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
        let mut is_prefix = true;
        for (actual, wanted) in self.input.iter().zip(tag.iter()) {
            if actual != wanted {
                is_prefix = false;
                break;
            }
        }
        if is_prefix && self.input.len() < tag.len() {
            return Err(WireError::new(
                ErrorLabel::Truncated,
                "tag",
                self.input.len(),
            ));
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

    fn count(
        &mut self,
        min_item_len: usize,
        field: &'static str,
    ) -> Result<(usize, usize), WireError> {
        let (count32, count_at) = self.n(field)?;
        let count = usize::try_from(count32)
            .map_err(|_| WireError::new(ErrorLabel::Malformed, field, count_at))?;
        let needed = count
            .checked_mul(min_item_len.max(1))
            .ok_or_else(|| WireError::new(ErrorLabel::Malformed, field, count_at))?;
        if count > MAX_LIST_ITEMS || needed > self.remaining() {
            return Err(WireError::new(ErrorLabel::Malformed, field, count_at));
        }
        Ok((count, count_at))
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
    // Feature: m4-server-core, Property AT-13/AT-C11/AT-16: delegation/v2 wire codec and admission
    use super::*;
    use crate::config::{Profile, ProfileSet};

    const TAG_LEN: usize = 20;
    const TOTAL_LEN: usize = 474;
    const SH_ALGORITHM_CONTENT: usize = 51;
    const SH_KEY_IDS_COUNT: usize = 60;
    const SH_KEY_ID_PREFIX: usize = 64;
    const CTX_DOMAIN_PREFIX: usize = 116;
    const CTX_DOMAIN_CONTENT: usize = 120;
    const CTX_JOURNAL_PREFIX: usize = 136;
    const CTX_JOURNAL_CONTENT: usize = 140;
    const CTX_REPO_PREFIX: usize = 156;
    const CTX_REPO_CONTENT: usize = 160;
    const CTX_TARGET_LOG_PREFIX: usize = 176;
    const CTX_TARGET_LOG_CONTENT: usize = 180;
    const CTX_POLICY_EPOCH_AT: usize = 203;
    const DELEGATOR_PREFIX: usize = 204;
    const AGENT_ALG_CONTENT: usize = 260;
    const AGENT_PUBLIC_PREFIX: usize = 269;
    const WORKLOAD_CONTENT: usize = 309;
    const RUN_ID_PREFIX: usize = 320;
    const SCOPES_COUNT: usize = 332;
    const SCOPE_REPO_PREFIX: usize = 336;
    const SCOPE_REPO_CONTENT: usize = 340;
    const PATH_COUNT: usize = 356;
    const PATH_FIRST_CONTENT: usize = 364;
    const PATH_SECOND_CONTENT: usize = 369;
    const ACTION_COUNT: usize = 370;
    const ACTION1_START: usize = 374;
    const ACTION1_AT: usize = 381;
    const ACTION2_AT: usize = 389;
    const ACTION5_AT: usize = 397;
    const ACTION9_AT: usize = 421;
    const NOT_BEFORE_AT: usize = 429;
    const DENY_COUNT: usize = 470;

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
        test_b(&[fill; 16])
    }

    fn test_k(fill: u8) -> Vec<u8> {
        test_b(&[fill; 48])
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
            ("tag", b"pqvcs/delegation/v2\0".to_vec()),
            ("sh.profile", test_b(b"pqvcs-profile-strict-v1")),
            ("sh.algorithm", test_b(b"ML-DSA-87")),
            ("sh.keyIDs", test_n(1)),
            ("sh.keyID", test_k(0x4e)),
            ("ctx.domain", test_d(1)),
            ("ctx.journal", test_d(2)),
            ("ctx.repo", test_d(3)),
            ("ctx.targetLog", test_d(4)),
            ("ctx.policyEpoch", test_u(7)),
            ("delegator", test_k(0xd0)),
            ("agentKey.alg", test_b(b"ML-DSA-87")),
            ("agentKey.public", test_b(&[0xa5; 32])),
            ("workloadID", test_b(b"local:agent")),
            ("runID", test_b(b"run-0001")),
            ("scopes", test_n(1)),
            ("scope.repoID", test_d(3)),
            ("scope.pathPatterns", test_n(2)),
            ("scope.pathPattern.a", test_b(b"a")),
            ("scope.pathPattern.b", test_b(b"b")),
            ("scope.actionTypes", test_n(6)),
            ("action.land", test_u(1)),
            ("action.review", test_u(2)),
            ("action.run_start", test_u(5)),
            ("action.redaction", test_u(6)),
            ("action.undo", test_u(7)),
            ("action.attestation", test_u(9)),
            ("notBeforeMs", test_u(1_000)),
            ("expiryMs", test_u(2_000)),
            ("maxFiles", test_u(0)),
            ("maxDeletes", test_u(0)),
            ("maxBytes", test_u(0)),
            ("maxOperations", test_u(0)),
            ("denyPatterns", test_n(0)),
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
            domain: [1; REPO_ID_LEN],
            journal: [2; REPO_ID_LEN],
            repo: [3; REPO_ID_LEN],
            target_log: [4; REPO_ID_LEN],
            policy_epoch: 7,
        }
    }

    fn expect() -> Expect {
        Expect { ctx: ctx_value() }
    }

    fn expected_record() -> DelegationV2 {
        DelegationV2 {
            signed_header: SignedHeader {
                profile: Profile::Strict,
                algorithm: SignatureAlgorithm::MlDsa87,
                key_ids: vec![[0x4e; KEY_ID_LEN]],
            },
            ctx: ctx_value(),
            delegator: [0xd0; KEY_ID_LEN],
            agent_key: AgentKey {
                algorithm: SignatureAlgorithm::MlDsa87,
                public: vec![0xa5; 32],
            },
            workload_id: b"local:agent".to_vec(),
            run_id: b"run-0001".to_vec(),
            scopes: vec![DelegationScope {
                repo_id: [3; REPO_ID_LEN],
                path_patterns: vec![b"a".to_vec(), b"b".to_vec()],
                action_types: vec![
                    ActionType::Land,
                    ActionType::Review,
                    ActionType::AgentRunStart,
                    ActionType::Redaction,
                    ActionType::Undo,
                    ActionType::Attestation,
                ],
            }],
            not_before_ms: 1_000,
            expiry_ms: 2_000,
            max_files: 0,
            max_deletes: 0,
            max_bytes: 0,
            max_operations: 0,
            deny_patterns: Vec::new(),
        }
    }

    fn decode(bytes: &[u8]) -> Result<DelegationV2, WireError> {
        DelegationV2::decode(bytes, &expect())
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
            0x6f, 0x6e, 0x2f, 0x76, 0x32, 0x00,
        ];
        assert_eq!(&bytes[..TAG_LEN], &TAG_HEX);
        assert_eq!(bytes.len(), TOTAL_LEN);
        assert_eq!(&bytes[20..24], &23_u32.to_be_bytes());
        assert_eq!(
            &bytes[SH_PROFILE_CONTENT_OFFSET..SH_PROFILE_CONTENT_OFFSET + 23],
            b"pqvcs-profile-strict-v1"
        );
        assert_eq!(
            &bytes[SH_KEY_IDS_COUNT..SH_KEY_IDS_COUNT + 4],
            &1_u32.to_be_bytes()
        );
        assert_eq!(
            &bytes[CTX_DOMAIN_CONTENT..CTX_DOMAIN_CONTENT + 16],
            &[1; REPO_ID_LEN]
        );
        assert_eq!(
            &bytes[CTX_REPO_CONTENT..CTX_REPO_CONTENT + 16],
            &[3; REPO_ID_LEN]
        );
        assert_eq!(
            &bytes[CTX_POLICY_EPOCH_AT - 7..=CTX_POLICY_EPOCH_AT],
            &7_u64.to_be_bytes()
        );
        assert_eq!(
            &bytes[ACTION1_START..ACTION1_START + 8],
            &1_u64.to_be_bytes()
        );
        assert_eq!(&bytes[DENY_COUNT..TOTAL_LEN], &0_u32.to_be_bytes());

        let record = decode(&bytes).unwrap();
        assert_eq!(record, expected_record());
        assert_eq!(record.encode().unwrap(), bytes);
        assert_eq!(
            record.admit(&ProfileSet::singleton(Profile::Strict)),
            Ok(())
        );
    }

    #[test]
    fn alternate_valid_workload_and_window_boundary_roundtrip() {
        let attempt = with_part(
            "workloadID",
            test_b(b"attempt:0123456789abcdef0123456789abcdef"),
        );
        let record = decode(&attempt).unwrap();
        assert_eq!(
            record.workload_id,
            b"attempt:0123456789abcdef0123456789abcdef"
        );
        assert_eq!(record.encode().unwrap(), attempt);

        let boundary = with_part("expiryMs", test_u(1_000 + MAX_WINDOW_MS));
        assert!(decode(&boundary).is_ok());
    }

    #[test]
    fn near_miss_tags_are_unknown_record_at_zero() {
        for tag in [
            &b"pqvcs/delegation/v1\0"[..],
            b"pqvcs/delegation/v3\0",
            b"pqvcs/Delegation/v2\0",
            b"pqvcs/delegation/v2x",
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
    fn signed_header_field_negatives_have_exact_positions() {
        assert_decode_error(
            &with_part("sh.profile", test_b(b"pqvcs-profile-unknown")),
            ErrorLabel::InvalidValue,
            "sh.profile",
            SH_PROFILE_CONTENT_OFFSET,
        );
        assert_decode_error(
            &with_part("sh.algorithm", test_b(b"ML-DSA-88")),
            ErrorLabel::InvalidValue,
            "sh.algorithm",
            SH_ALGORITHM_CONTENT,
        );
        assert_decode_error(
            &with_part("sh.algorithm", test_b(b"id-MLDSA87-ECDSA-P384-SHA512")),
            ErrorLabel::InvalidValue,
            "sh.algorithm",
            SH_ALGORITHM_CONTENT,
        );

        let mut wrong_count = good_bytes();
        write_u32(&mut wrong_count, SH_KEY_IDS_COUNT, 2);
        assert_decode_error(
            &wrong_count,
            ErrorLabel::InvalidValue,
            "sh.keyIDs",
            SH_KEY_IDS_COUNT,
        );
        assert_decode_error(
            &with_part("sh.keyID", test_b(&[0x4e; KEY_ID_LEN - 1])),
            ErrorLabel::Malformed,
            "sh.keyID",
            SH_KEY_ID_PREFIX,
        );
    }

    #[test]
    fn ctx_field_negatives_have_exact_positions() {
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

        for (part, prefix, field) in [
            ("ctx.domain", CTX_DOMAIN_PREFIX, "ctx.domain"),
            ("ctx.journal", CTX_JOURNAL_PREFIX, "ctx.journal"),
            ("ctx.repo", CTX_REPO_PREFIX, "ctx.repo"),
            ("ctx.targetLog", CTX_TARGET_LOG_PREFIX, "ctx.targetLog"),
        ] {
            assert_decode_error(
                &with_part(part, test_b(&[7; REPO_ID_LEN - 1])),
                ErrorLabel::Malformed,
                field,
                prefix,
            );
        }
    }

    #[test]
    fn key_workload_run_and_scope_field_negatives_have_exact_positions() {
        let mut bad_delegator = good_bytes();
        write_u32(&mut bad_delegator, DELEGATOR_PREFIX, 47);
        assert_decode_error(
            &bad_delegator,
            ErrorLabel::Malformed,
            "delegator",
            DELEGATOR_PREFIX,
        );

        let mut unknown_agent_alg = good_bytes();
        unknown_agent_alg[AGENT_ALG_CONTENT] ^= 0x80;
        assert_decode_error(
            &unknown_agent_alg,
            ErrorLabel::InvalidValue,
            "agentKey.alg",
            AGENT_ALG_CONTENT,
        );
        assert_decode_error(
            &with_part("agentKey.alg", test_b(b"id-MLDSA87-ECDSA-P384-SHA512")),
            ErrorLabel::InvalidValue,
            "agentKey.alg",
            AGENT_ALG_CONTENT,
        );

        let mut huge_public = good_bytes();
        write_u32(&mut huge_public, AGENT_PUBLIC_PREFIX, u32::MAX);
        assert_decode_error(
            &huge_public,
            ErrorLabel::Malformed,
            "agentKey.public",
            AGENT_PUBLIC_PREFIX,
        );

        let mut bad_local = good_bytes();
        bad_local[WORKLOAD_CONTENT] = b'L';
        assert_decode_error(
            &bad_local,
            ErrorLabel::InvalidValue,
            "workloadID",
            WORKLOAD_CONTENT,
        );
        assert_decode_error(
            &with_part(
                "workloadID",
                test_b(b"attempt:0123456789ABCDEF0123456789abcdef"),
            ),
            ErrorLabel::InvalidValue,
            "workloadID",
            WORKLOAD_CONTENT,
        );

        let mut bad_run_len = good_bytes();
        write_u32(&mut bad_run_len, RUN_ID_PREFIX, 1_000);
        assert_decode_error(&bad_run_len, ErrorLabel::Malformed, "runID", RUN_ID_PREFIX);

        for count in [0_u32, 2] {
            let mut bad_count = good_bytes();
            write_u32(&mut bad_count, SCOPES_COUNT, count);
            assert_decode_error(
                &bad_count,
                ErrorLabel::ScopeMismatch,
                "scopes",
                SCOPES_COUNT,
            );
        }

        let mut foreign_repo = good_bytes();
        foreign_repo[SCOPE_REPO_CONTENT] ^= 0x80;
        assert_decode_error(
            &foreign_repo,
            ErrorLabel::ScopeMismatch,
            "scope.repoID",
            SCOPE_REPO_CONTENT,
        );
        let mut short_repo = good_bytes();
        write_u32(&mut short_repo, SCOPE_REPO_PREFIX, 15);
        assert_decode_error(
            &short_repo,
            ErrorLabel::Malformed,
            "scope.repoID",
            SCOPE_REPO_PREFIX,
        );
    }

    #[test]
    fn list_canonical_form_negatives_have_exact_positions() {
        let mut reversed_paths = good_bytes();
        reversed_paths[PATH_FIRST_CONTENT] = b'b';
        reversed_paths[PATH_SECOND_CONTENT] = b'a';
        assert_decode_error(
            &reversed_paths,
            ErrorLabel::InvalidValue,
            "scope.pathPattern",
            PATH_SECOND_CONTENT,
        );

        let mut duplicate_paths = good_bytes();
        duplicate_paths[PATH_SECOND_CONTENT] = b'a';
        assert_decode_error(
            &duplicate_paths,
            ErrorLabel::InvalidValue,
            "scope.pathPattern",
            PATH_SECOND_CONTENT,
        );

        for code in [0_u64, 11] {
            let mut bad = good_bytes();
            write_u64(&mut bad, ACTION1_START, code);
            assert_decode_error(
                &bad,
                ErrorLabel::InvalidValue,
                "scope.actionType",
                ACTION1_AT,
            );
        }

        let mut unsorted_actions = good_bytes();
        write_u64(&mut unsorted_actions, ACTION1_START + 8, 6);
        assert_decode_error(
            &unsorted_actions,
            ErrorLabel::InvalidValue,
            "scope.actionType",
            ACTION5_AT,
        );

        let mut duplicate_actions = good_bytes();
        write_u64(&mut duplicate_actions, ACTION1_START + 8, 1);
        assert_decode_error(
            &duplicate_actions,
            ErrorLabel::InvalidValue,
            "scope.actionType",
            ACTION2_AT,
        );
    }

    #[test]
    fn window_negatives_have_exact_positions() {
        for part_value in [
            ("notBeforeMs", test_u(2_000)),
            ("expiryMs", test_u(999)),
            ("expiryMs", test_u(1_000 + MAX_WINDOW_MS + 1)),
        ] {
            assert_decode_error(
                &with_part(part_value.0, part_value.1),
                ErrorLabel::InvalidValue,
                "notBeforeMs",
                NOT_BEFORE_AT,
            );
        }
    }

    #[test]
    fn deny_list_canonical_form_negatives_have_exact_positions() {
        let reversed = with_part(
            "denyPatterns",
            [test_n(2), test_b(b"b"), test_b(b"a")].concat(),
        );
        assert_decode_error(&reversed, ErrorLabel::InvalidValue, "denyPattern", 483);

        let duplicate = with_part(
            "denyPatterns",
            [test_n(2), test_b(b"a"), test_b(b"a")].concat(),
        );
        assert_decode_error(&duplicate, ErrorLabel::InvalidValue, "denyPattern", 483);
    }

    #[test]
    fn malformed_deny_pattern_is_refused_by_decode_encode_and_admission() {
        let active = ProfileSet::singleton(Profile::Strict);
        let malformed = b"src/embedded**x";
        let bytes = with_part("denyPatterns", [test_n(1), test_b(malformed)].concat());
        let refusal = error(ErrorLabel::InvalidValue, "denyPattern", 478);
        assert_eq!(decode(&bytes).unwrap_err(), refusal.clone());

        let mut record = expected_record();
        record.deny_patterns = vec![malformed.to_vec()];
        assert_eq!(record.encode().unwrap_err(), refusal.clone());
        assert_eq!(record.admit(&active).unwrap_err(), refusal);
    }

    #[test]
    fn deny_list_obeys_wire_count_and_record_size_limits() {
        let mut too_many = good_bytes();
        write_u32(&mut too_many, DENY_COUNT, (MAX_LIST_ITEMS + 1) as u32);
        assert_decode_error(&too_many, ErrorLabel::Malformed, "denyPatterns", DENY_COUNT);

        let mut record = expected_record();
        record.deny_patterns = vec![b"a".to_vec(); MAX_LIST_ITEMS + 1];
        assert_eq!(
            record.encode().unwrap_err(),
            error(ErrorLabel::Malformed, "denyPatterns", DENY_COUNT)
        );

        let patterns: Vec<Vec<u8>> = (0..65)
            .map(|index| {
                let prefix = format!("{index:04}");
                let mut pattern = prefix.into_bytes();
                pattern.resize(255, b'a');
                for _ in 0..14 {
                    pattern.push(b'/');
                    let segment_end = pattern.len() + 255;
                    pattern.resize(segment_end, b'a');
                }
                pattern.push(b'/');
                let final_segment_end = pattern.len() + 200;
                pattern.resize(final_segment_end, b'a');
                pattern
            })
            .collect();
        let encoded_patterns = patterns
            .iter()
            .flat_map(|pattern| test_b(pattern))
            .collect::<Vec<_>>();
        let oversized_list = with_part(
            "denyPatterns",
            [test_n(patterns.len()), encoded_patterns].concat(),
        );
        assert!(patterns.len() <= MAX_LIST_ITEMS);
        assert!(oversized_list.len() > MAX_RECORD_BYTES);
        assert_decode_error(&oversized_list, ErrorLabel::Malformed, "record", 0);

        let mut under_limit = expected_record();
        under_limit.deny_patterns = patterns[..64].to_vec();
        let crossing_pattern_offset = under_limit.encode().unwrap().len();
        let mut record = expected_record();
        record.deny_patterns = patterns;
        assert!(record.deny_patterns.len() <= MAX_LIST_ITEMS);
        assert_eq!(
            record.encode().unwrap_err(),
            error(
                ErrorLabel::Malformed,
                "denyPattern",
                crossing_pattern_offset
            )
        );
    }

    #[test]
    fn forbidden_action_types_decode_but_are_never_admitted() {
        let active = ProfileSet::singleton(Profile::Strict);
        for (code, variant, part, index, at) in [
            (3_u64, ActionType::Approval, "action.review", 1, ACTION2_AT),
            (
                4_u64,
                ActionType::PermissionChange,
                "action.review",
                1,
                ACTION2_AT,
            ),
            (
                8_u64,
                ActionType::QuarantineDecision,
                "action.attestation",
                5,
                ACTION9_AT,
            ),
            (
                10_u64,
                ActionType::KeyChange,
                "action.attestation",
                5,
                ACTION9_AT,
            ),
        ] {
            let bytes = with_part(part, test_u(code));
            let before = bytes.clone();
            let decoded = decode(&bytes).unwrap();
            assert_eq!(decoded.scopes[0].action_types[index], variant);
            assert_eq!(decoded.encode().unwrap(), bytes);
            assert_eq!(bytes, before);
            let refusal = error(ErrorLabel::InvalidValue, "scope.actionType", at);
            assert_eq!(decoded.admit(&active), Err(refusal.clone()));
            assert_eq!(decoded.admit(&active), Err(refusal));
        }
    }

    #[test]
    fn nonzero_budgets_and_deny_round_trip_and_are_admitted() {
        let active = ProfileSet::singleton(Profile::Strict);
        let bytes = good_parts()
            .with("maxFiles", test_u(2))
            .with("maxDeletes", test_u(1))
            .with("maxBytes", test_u(4_096))
            .with("maxOperations", test_u(8))
            .with(
                "denyPatterns",
                [test_n(2), test_b(b"a"), test_b(b"b")].concat(),
            )
            .bytes();
        assert!(bytes.len() > TOTAL_LEN);
        let decoded = decode(&bytes).unwrap();
        assert_eq!(decoded.max_files, 2);
        assert_eq!(decoded.max_deletes, 1);
        assert_eq!(decoded.max_bytes, 4_096);
        assert_eq!(decoded.max_operations, 8);
        assert_eq!(decoded.deny_patterns, vec![b"a".to_vec(), b"b".to_vec()]);
        assert_eq!(decoded.encode().unwrap(), bytes);
        assert_eq!(decoded.admit(&active), Ok(()));

        let mut record = expected_record();
        record.max_files = 2;
        record.max_deletes = 1;
        record.max_bytes = 4_096;
        record.max_operations = 8;
        record.deny_patterns = vec![b"a".to_vec(), b"b".to_vec()];
        assert_eq!(record.encode().unwrap(), bytes);
        assert_eq!(record.admit(&active), Ok(()));
    }

    #[test]
    fn manually_built_noncanonical_deny_lists_are_not_encoded_or_admitted() {
        let active = ProfileSet::singleton(Profile::Strict);
        for patterns in [
            vec![b"b".to_vec(), b"a".to_vec()],
            vec![b"a".to_vec(), b"a".to_vec()],
        ] {
            let mut record = expected_record();
            record.deny_patterns = patterns;
            let refusal = error(ErrorLabel::InvalidValue, "denyPattern", 483);
            assert_eq!(record.encode().unwrap_err(), refusal.clone());
            assert_eq!(record.admit(&active).unwrap_err(), refusal);
        }
    }

    #[test]
    fn inactive_profile_is_never_admitted() {
        let record = decode(&good_bytes()).unwrap();
        let inactive = ProfileSet::singleton(Profile::Default);
        let refusal = error(
            ErrorLabel::NotEnabled,
            "sh.profile",
            SH_PROFILE_CONTENT_OFFSET,
        );
        assert_eq!(record.admit(&inactive), Err(refusal.clone()));
        assert_eq!(record.admit(&inactive), Err(refusal));
        assert_eq!(
            record.admit(&ProfileSet::singleton(Profile::Strict)),
            Ok(())
        );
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
        bad[CTX_REPO_CONTENT] ^= 0x80;
        let bad_before = bad.clone();
        let first_error = decode(&bad).unwrap_err();
        let second_error = decode(&bad).unwrap_err();
        assert_eq!(first_error, second_error);
        assert_eq!(bad, bad_before);

        let record = expected_record();
        let record_before = record.clone();
        let inactive = ProfileSet::singleton(Profile::Default);
        let first_refusal = record.admit(&inactive).unwrap_err();
        let second_refusal = record.admit(&inactive).unwrap_err();
        assert_eq!(first_refusal, second_refusal);
        assert_eq!(record, record_before);
    }

    #[test]
    fn every_truncation_length_is_refused_without_a_panic() {
        let good = good_bytes();
        for cut in 0..good.len() {
            let err = decode(&good[..cut]).unwrap_err();
            match err.label {
                ErrorLabel::Truncated => assert_eq!(err.offset, cut, "cut {cut}"),
                ErrorLabel::Malformed => assert!(err.offset < cut, "cut {cut}"),
                other => panic!("cut {cut}: {other:?}"),
            }
        }
    }

    #[test]
    fn huge_counts_and_lengths_are_refused_before_allocation() {
        for (at, field) in [
            (SH_KEY_IDS_COUNT, "sh.keyIDs"),
            (SCOPES_COUNT, "scopes"),
            (PATH_COUNT, "scope.pathPatterns"),
            (ACTION_COUNT, "scope.actionTypes"),
            (DENY_COUNT, "denyPatterns"),
        ] {
            let mut bad = good_bytes();
            write_u32(&mut bad, at, u32::MAX);
            assert_decode_error(&bad, ErrorLabel::Malformed, field, at);
        }

        for (at, field) in [
            (DELEGATOR_PREFIX, "delegator"),
            (AGENT_PUBLIC_PREFIX, "agentKey.public"),
            (RUN_ID_PREFIX, "runID"),
        ] {
            let mut bad = good_bytes();
            write_u32(&mut bad, at, u32::MAX);
            assert_decode_error(&bad, ErrorLabel::Malformed, field, at);
        }
    }

    #[test]
    fn trailing_byte_is_refused_at_first_unconsumed_byte() {
        let mut trailing = good_bytes();
        trailing.push(0);
        assert_decode_error(&trailing, ErrorLabel::TrailingBytes, "trailing", TOTAL_LEN);
    }
}
