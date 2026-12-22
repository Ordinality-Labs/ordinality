//! Scope and endorsement codec for detached authorization packages.
//!
//! This is a deterministic boundary codec for the M4 core and its simulator,
//! not the wire-format freeze. It implements the scoped signature input and
//! package encoding from design.md "Event bodies and endorsements" (Q 2.1,
//! 3.1, 12.1):
//!
//! ```text
//! CTX     = D(domain) || D(journal) || B(repo) || D(targetLog) || U(policyEpoch)
//! package = U(role) || K(signer) || B(sigAlg) || B(sig)
//! input   = "ord/auth/1\0" || SH(signer) || CTX || U(eventType)
//!           || B(exactTagIncludingNUL) || U(role) || K(signer)
//!           || B(subjectPayload) || B(priorPolicyDigest)
//! ```
//!
//! Encoding choices, matching `crate::encoding`: `U` is an 8-byte big-endian
//! `u64`; `B` is a 4-byte big-endian length followed by the bytes; `D` and `K`
//! are fixed-width identifiers; a package list `L` is a 4-byte big-endian
//! count followed by packages sorted by `(role, keyID)` with no duplicates.
//! `B(repo)` is empty only for a domain operation, otherwise exactly the
//! 16-byte repository-log ID. `SH(signer)` is a caller-supplied 48-byte digest;
//! this crate computes no hashes.
//!
//! The [`AuthScope`] record additionally binds the exact parent (prior header
//! digest) and the old policy digest so a verifier can compare the binding it
//! expects with the one presented. It is a signature-input field set, not a
//! new admitted tag or content ID. [`check_scope`] refuses any mismatch of
//! role, tag, event type, log (thus segment), epoch, scope, key class, parent
//! or prior policy, even when the signature itself would verify elsewhere.

use std::fmt;

use crate::sign::MAX_SIGNATURE_BYTES;
use pqvcs_server_error::error::{DomainError, RefusalReason};
use pqvcs_server_foundation::id::{AuthorityDomainId, Digest48, LogId, RepoLogId, DIGEST48_LEN};

/// Domain-separation prefix of every authorizing signature input.
pub const AUTH_INPUT_PREFIX: &[u8] = b"ord/auth/1\0";
/// Cap on a signature algorithm identifier in bytes.
pub const MAX_SIG_ALG_BYTES: usize = 64;
/// Cap on an exact record tag, including its trailing NUL, in bytes.
pub const MAX_TAG_BYTES: usize = 64;
/// Cap on the number of packages in one list.
pub const MAX_PACKAGES: usize = 64;

/// Why an endorsement value was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EndorsementErrorKind {
    /// Input ended inside a field.
    Truncated,
    /// A length or count exceeds the remaining input or a configured cap.
    LengthOverflow,
    /// Bytes remain after a complete value.
    TrailingBytes,
    /// The repository field is neither empty nor exactly 16 bytes.
    BadRepoLength,
    /// The role is 0, the reserved role 10, or above 11.
    InvalidRole,
    /// The event type is above 12.
    InvalidEventType,
    /// Event type 9 (multi-repo batch) is reserved in M4.
    ReservedEventType,
    /// The tag is empty, lacks its single trailing NUL, or contains another NUL.
    BadTag,
    /// The prior policy digest is neither empty nor exactly 48 bytes.
    BadPriorPolicyLength,
    /// The parent digest is neither empty nor exactly 48 bytes.
    BadParentLength,
    /// Genesis must use epoch 0, no prior policy and no parent.
    GenesisShape,
    /// A non-genesis event must name its prior policy and parent.
    MissingPrior,
    /// Packages are not sorted by `(role, keyID)`.
    UnsortedPackages,
    /// Two packages share the same `(role, keyID)`.
    DuplicatePackage,
    /// The signature algorithm is empty.
    EmptySigAlg,
    /// The signature is empty.
    EmptySignature,
    /// Authority domain differs from the expected binding.
    DomainMismatch,
    /// Journal differs from the expected binding.
    JournalMismatch,
    /// Repository scope differs from the expected binding.
    RepoMismatch,
    /// Target log (thus segment) differs from the expected binding.
    LogMismatch,
    /// Policy epoch differs from the expected binding.
    EpochMismatch,
    /// Event type differs from the expected binding.
    EventTypeMismatch,
    /// Tag (intended purpose) differs from the expected binding.
    TagMismatch,
    /// Signature role differs from the expected binding.
    RoleMismatch,
    /// Prior policy digest differs from the expected binding.
    PriorPolicyMismatch,
    /// Parent digest differs from the expected binding.
    ParentMismatch,
    /// The signer's key class does not match the class its role requires.
    KeyClassMismatch,
}

impl EndorsementErrorKind {
    /// Stable machine-readable code.
    pub fn code(self) -> &'static str {
        match self {
            Self::Truncated => "ERR_ENDORSEMENT_TRUNCATED",
            Self::LengthOverflow => "ERR_ENDORSEMENT_LENGTH_OVERFLOW",
            Self::TrailingBytes => "ERR_ENDORSEMENT_TRAILING_BYTES",
            Self::BadRepoLength => "ERR_ENDORSEMENT_BAD_REPO_LENGTH",
            Self::InvalidRole => "ERR_ENDORSEMENT_INVALID_ROLE",
            Self::InvalidEventType => "ERR_ENDORSEMENT_INVALID_EVENT_TYPE",
            Self::ReservedEventType => "ERR_ENDORSEMENT_RESERVED_EVENT_TYPE",
            Self::BadTag => "ERR_ENDORSEMENT_BAD_TAG",
            Self::BadPriorPolicyLength => "ERR_ENDORSEMENT_BAD_PRIOR_POLICY_LENGTH",
            Self::BadParentLength => "ERR_ENDORSEMENT_BAD_PARENT_LENGTH",
            Self::GenesisShape => "ERR_ENDORSEMENT_GENESIS_SHAPE",
            Self::MissingPrior => "ERR_ENDORSEMENT_MISSING_PRIOR",
            Self::UnsortedPackages => "ERR_ENDORSEMENT_UNSORTED_PACKAGES",
            Self::DuplicatePackage => "ERR_ENDORSEMENT_DUPLICATE_PACKAGE",
            Self::EmptySigAlg => "ERR_ENDORSEMENT_EMPTY_SIG_ALG",
            Self::EmptySignature => "ERR_ENDORSEMENT_EMPTY_SIGNATURE",
            Self::DomainMismatch => "ERR_ENDORSEMENT_DOMAIN_MISMATCH",
            Self::JournalMismatch => "ERR_ENDORSEMENT_JOURNAL_MISMATCH",
            Self::RepoMismatch => "ERR_ENDORSEMENT_REPO_MISMATCH",
            Self::LogMismatch => "ERR_ENDORSEMENT_LOG_MISMATCH",
            Self::EpochMismatch => "ERR_ENDORSEMENT_EPOCH_MISMATCH",
            Self::EventTypeMismatch => "ERR_ENDORSEMENT_EVENT_TYPE_MISMATCH",
            Self::TagMismatch => "ERR_ENDORSEMENT_TAG_MISMATCH",
            Self::RoleMismatch => "ERR_ENDORSEMENT_ROLE_MISMATCH",
            Self::PriorPolicyMismatch => "ERR_ENDORSEMENT_PRIOR_POLICY_MISMATCH",
            Self::ParentMismatch => "ERR_ENDORSEMENT_PARENT_MISMATCH",
            Self::KeyClassMismatch => "ERR_ENDORSEMENT_KEY_CLASS_MISMATCH",
        }
    }
}

/// An endorsement refusal with the byte offset where decoding failed.
///
/// Comparison refusals from [`check_scope`] carry offset 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EndorsementError {
    /// What failed.
    pub kind: EndorsementErrorKind,
    /// Byte offset of the failing field in the decoded input.
    pub offset: usize,
}

impl fmt::Display for EndorsementError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} at byte {}", self.kind.code(), self.offset)
    }
}

impl std::error::Error for EndorsementError {}

impl From<EndorsementError> for DomainError {
    fn from(err: EndorsementError) -> Self {
        use EndorsementErrorKind as K;
        let reason = match err.kind {
            K::LengthOverflow => RefusalReason::BoundExceeded,
            K::DomainMismatch => RefusalReason::AuthorityDomainMismatch,
            K::RepoMismatch => RefusalReason::RepoLogMismatch,
            K::JournalMismatch | K::LogMismatch => RefusalReason::LogIdMismatch,
            K::EpochMismatch
            | K::EventTypeMismatch
            | K::TagMismatch
            | K::RoleMismatch
            | K::PriorPolicyMismatch
            | K::ParentMismatch
            | K::KeyClassMismatch => RefusalReason::InvalidSignaturePackage,
            _ => RefusalReason::MalformedInput,
        };
        DomainError::refused(reason)
    }
}

const fn fail(kind: EndorsementErrorKind, offset: usize) -> EndorsementError {
    EndorsementError { kind, offset }
}

/// Detached signature roles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Role {
    /// 1: original subject signature.
    OriginalSubject,
    /// 2: proposer.
    Proposer,
    /// 3: admin approval.
    AdminApprove,
    /// 4: subject proof of possession.
    SubjectPop,
    /// 5: current recovery.
    CurrentRecovery,
    /// 6: new recovery proof of possession.
    NewRecoveryPop,
    /// 7: independent notice or release.
    IndependentNotice,
    /// 8: predecessor log.
    PredecessorLog,
    /// 9: scoped artifact promotion.
    ScopedArtifactPromotion,
    /// 11: new notice proof of possession.
    NewNoticePop,
}

impl Role {
    /// Wire value.
    pub fn code(self) -> u64 {
        match self {
            Self::OriginalSubject => 1,
            Self::Proposer => 2,
            Self::AdminApprove => 3,
            Self::SubjectPop => 4,
            Self::CurrentRecovery => 5,
            Self::NewRecoveryPop => 6,
            Self::IndependentNotice => 7,
            Self::PredecessorLog => 8,
            Self::ScopedArtifactPromotion => 9,
            Self::NewNoticePop => 11,
        }
    }

    /// Parses a wire value; 0, reserved 10 and values above 11 refuse.
    pub fn from_code(code: u64) -> Option<Self> {
        Some(match code {
            1 => Self::OriginalSubject,
            2 => Self::Proposer,
            3 => Self::AdminApprove,
            4 => Self::SubjectPop,
            5 => Self::CurrentRecovery,
            6 => Self::NewRecoveryPop,
            7 => Self::IndependentNotice,
            8 => Self::PredecessorLog,
            9 => Self::ScopedArtifactPromotion,
            11 => Self::NewNoticePop,
            _ => return None,
        })
    }

    /// The key class a signer in this role must hold.
    pub fn key_class(self) -> KeyClass {
        match self {
            Self::OriginalSubject | Self::SubjectPop => KeyClass::Subject,
            Self::Proposer | Self::AdminApprove => KeyClass::Admin,
            Self::CurrentRecovery | Self::NewRecoveryPop => KeyClass::Recovery,
            Self::IndependentNotice | Self::NewNoticePop => KeyClass::Notice,
            Self::PredecessorLog => KeyClass::Log,
            Self::ScopedArtifactPromotion => KeyClass::Release,
        }
    }
}

/// Class of an enrolled signing key, as the roster records it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum KeyClass {
    /// A subject (user or device) key.
    Subject,
    /// A domain or repository admin key.
    Admin,
    /// A recovery key.
    Recovery,
    /// An independent notice or release-notice key.
    Notice,
    /// A log signing key.
    Log,
    /// An enrolled release-purpose artifact key.
    Release,
}

/// Authority event types from the event table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct EventType(u64);

impl EventType {
    /// Type 0, AuthorityGenesis.
    pub const GENESIS: Self = Self(0);
    /// Type 9, MultiRepoBatchAccepted: reserved in M4.
    pub const RESERVED_BATCH: u64 = 9;
    /// Highest defined event type.
    pub const MAX: u64 = 12;

    /// Parses an event type admissible for append; 9 and values above 12 refuse.
    pub fn from_code(code: u64) -> Result<Self, EndorsementErrorKind> {
        if code > Self::MAX {
            Err(EndorsementErrorKind::InvalidEventType)
        } else if code == Self::RESERVED_BATCH {
            Err(EndorsementErrorKind::ReservedEventType)
        } else {
            Ok(Self(code))
        }
    }

    /// Wire value.
    pub fn code(self) -> u64 {
        self.0
    }
}

/// The scope context `CTX`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ctx {
    /// Authority domain.
    pub domain: AuthorityDomainId,
    /// Domain journal `J`.
    pub journal: LogId,
    /// Repository log, `None` only for a domain operation.
    pub repo: Option<RepoLogId>,
    /// Target log, which is the segment identity.
    pub target_log: LogId,
    /// Policy epoch.
    pub policy_epoch: u64,
}

impl Ctx {
    /// Appends the canonical encoding.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self.domain.as_bytes());
        out.extend_from_slice(self.journal.as_bytes());
        match &self.repo {
            Some(repo) => push_bytes(out, repo.as_bytes()),
            None => push_bytes(out, &[]),
        }
        out.extend_from_slice(self.target_log.as_bytes());
        out.extend_from_slice(&self.policy_epoch.to_be_bytes());
    }

    /// Canonical encoding.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_into(&mut out);
        out
    }

    /// Decodes exactly one `CTX` with no trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, EndorsementError> {
        let mut reader = Reader::new(bytes);
        let ctx = reader.ctx()?;
        reader.finish()?;
        Ok(ctx)
    }
}

/// One detached signature package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Package {
    /// Signature role.
    pub role: Role,
    /// Signer key ID.
    pub signer: Digest48,
    /// Signature algorithm identifier.
    pub sig_alg: Vec<u8>,
    /// Signature bytes.
    pub sig: Vec<u8>,
}

impl Package {
    fn sort_key(&self) -> (u64, [u8; DIGEST48_LEN]) {
        (self.role.code(), self.signer.to_array())
    }

    fn validate(&self) -> Result<(), EndorsementErrorKind> {
        if self.sig_alg.is_empty() {
            return Err(EndorsementErrorKind::EmptySigAlg);
        }
        if self.sig.is_empty() {
            return Err(EndorsementErrorKind::EmptySignature);
        }
        if self.sig_alg.len() > MAX_SIG_ALG_BYTES || self.sig.len() > MAX_SIGNATURE_BYTES {
            return Err(EndorsementErrorKind::LengthOverflow);
        }
        Ok(())
    }

    /// Canonical encoding `U(role)||K(signer)||B(sigAlg)||B(sig)`.
    pub fn encode(&self) -> Result<Vec<u8>, EndorsementError> {
        self.validate().map_err(|kind| fail(kind, 0))?;
        let mut out = Vec::new();
        self.encode_into(&mut out);
        Ok(out)
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.role.code().to_be_bytes());
        out.extend_from_slice(self.signer.as_bytes());
        push_bytes(out, &self.sig_alg);
        push_bytes(out, &self.sig);
    }

    /// Decodes exactly one package with no trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, EndorsementError> {
        let mut reader = Reader::new(bytes);
        let package = reader.package()?;
        reader.finish()?;
        Ok(package)
    }
}

/// Encodes a package list `L(package)`, refusing unsorted or duplicate entries.
pub fn encode_packages(packages: &[Package]) -> Result<Vec<u8>, EndorsementError> {
    if packages.len() > MAX_PACKAGES {
        return Err(fail(EndorsementErrorKind::LengthOverflow, 0));
    }
    check_order(packages.iter().map(Package::sort_key)).map_err(|(kind, _)| fail(kind, 0))?;
    let mut out = Vec::new();
    let count =
        u32::try_from(packages.len()).map_err(|_| fail(EndorsementErrorKind::LengthOverflow, 0))?;
    out.extend_from_slice(&count.to_be_bytes());
    for package in packages {
        package.validate().map_err(|kind| fail(kind, 0))?;
        package.encode_into(&mut out);
    }
    Ok(out)
}

/// Decodes a package list, refusing unsorted, duplicate or trailing data.
pub fn decode_packages(bytes: &[u8]) -> Result<Vec<Package>, EndorsementError> {
    let mut reader = Reader::new(bytes);
    let count_at = reader.pos;
    let count = reader.u32()?;
    let count = usize::try_from(count)
        .ok()
        .filter(|count| *count <= MAX_PACKAGES)
        .ok_or(fail(EndorsementErrorKind::LengthOverflow, count_at))?;
    let mut packages = Vec::with_capacity(count);
    let mut previous: Option<(u64, [u8; DIGEST48_LEN])> = None;
    for _ in 0..count {
        let at = reader.pos;
        let package = reader.package()?;
        let key = package.sort_key();
        if let Some(prev) = previous {
            if key == prev {
                return Err(fail(EndorsementErrorKind::DuplicatePackage, at));
            }
            if key < prev {
                return Err(fail(EndorsementErrorKind::UnsortedPackages, at));
            }
        }
        previous = Some(key);
        packages.push(package);
    }
    reader.finish()?;
    Ok(packages)
}

fn check_order(
    keys: impl Iterator<Item = (u64, [u8; DIGEST48_LEN])>,
) -> Result<(), (EndorsementErrorKind, usize)> {
    let mut previous = None;
    for (index, key) in keys.enumerate() {
        if let Some(prev) = previous {
            if key == prev {
                return Err((EndorsementErrorKind::DuplicatePackage, index));
            }
            if key < prev {
                return Err((EndorsementErrorKind::UnsortedPackages, index));
            }
        }
        previous = Some(key);
    }
    Ok(())
}

/// The expected or presented authorization binding of one signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthScope {
    /// Scope context.
    pub ctx: Ctx,
    /// Event type.
    pub event_type: EventType,
    /// Exact record tag, including its single trailing NUL.
    pub tag: Vec<u8>,
    /// Signature role.
    pub role: Role,
    /// Exact parent header digest; `None` only at genesis.
    pub parent: Option<Digest48>,
    /// Old (prior) policy digest; `None` only at genesis.
    pub prior_policy: Option<Digest48>,
}

impl AuthScope {
    /// Checks shape rules that hold for every scope.
    pub fn validate(&self) -> Result<(), EndorsementErrorKind> {
        validate_tag(&self.tag)?;
        if self.event_type == EventType::GENESIS {
            if self.ctx.policy_epoch != 0 || self.prior_policy.is_some() || self.parent.is_some() {
                return Err(EndorsementErrorKind::GenesisShape);
            }
        } else if self.prior_policy.is_none() || self.parent.is_none() {
            return Err(EndorsementErrorKind::MissingPrior);
        }
        Ok(())
    }

    /// Canonical encoding
    /// `CTX||U(eventType)||B(tag)||U(role)||B(parent)||B(priorPolicy)`.
    pub fn encode(&self) -> Result<Vec<u8>, EndorsementError> {
        self.validate().map_err(|kind| fail(kind, 0))?;
        let mut out = self.ctx.encode();
        out.extend_from_slice(&self.event_type.code().to_be_bytes());
        push_bytes(&mut out, &self.tag);
        out.extend_from_slice(&self.role.code().to_be_bytes());
        push_opt_digest(&mut out, self.parent.as_ref());
        push_opt_digest(&mut out, self.prior_policy.as_ref());
        Ok(out)
    }

    /// Decodes exactly one scope with no trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, EndorsementError> {
        let mut reader = Reader::new(bytes);
        let ctx = reader.ctx()?;
        let type_at = reader.pos;
        let event_type = EventType::from_code(reader.u64()?).map_err(|kind| fail(kind, type_at))?;
        let tag_at = reader.pos;
        let tag = reader.bytes(MAX_TAG_BYTES)?.to_vec();
        validate_tag(&tag).map_err(|kind| fail(kind, tag_at))?;
        let role = reader.role()?;
        let parent = reader.opt_digest(EndorsementErrorKind::BadParentLength)?;
        let prior_policy = reader.opt_digest(EndorsementErrorKind::BadPriorPolicyLength)?;
        reader.finish()?;
        let scope = Self {
            ctx,
            event_type,
            tag,
            role,
            parent,
            prior_policy,
        };
        scope.validate().map_err(|kind| fail(kind, 0))?;
        Ok(scope)
    }

    /// Builds the exact authorizing signature input for one signer.
    ///
    /// `signer_hash` is `SH(signer)`, supplied by the caller.
    pub fn signing_input(
        &self,
        signer_hash: &Digest48,
        signer: &Digest48,
        subject_payload: &[u8],
    ) -> Result<Vec<u8>, EndorsementError> {
        self.validate().map_err(|kind| fail(kind, 0))?;
        if u32::try_from(subject_payload.len()).is_err() {
            return Err(fail(EndorsementErrorKind::LengthOverflow, 0));
        }
        let mut out = AUTH_INPUT_PREFIX.to_vec();
        out.extend_from_slice(signer_hash.as_bytes());
        self.ctx.encode_into(&mut out);
        out.extend_from_slice(&self.event_type.code().to_be_bytes());
        push_bytes(&mut out, &self.tag);
        out.extend_from_slice(&self.role.code().to_be_bytes());
        out.extend_from_slice(signer.as_bytes());
        push_bytes(&mut out, subject_payload);
        push_opt_digest(&mut out, self.prior_policy.as_ref());
        Ok(out)
    }
}

fn validate_tag(tag: &[u8]) -> Result<(), EndorsementErrorKind> {
    match tag.split_last() {
        Some((0, body)) if !body.is_empty() && !body.contains(&0) => Ok(()),
        _ => Err(EndorsementErrorKind::BadTag),
    }
}

/// Refuses a presented scope or package that does not match the expected
/// binding exactly.
///
/// `signer_class` is the class the roster records for `package.signer`.
/// The check runs before (and independently of) signature verification: a
/// signature that is valid over a different scope never authorizes this one.
pub fn check_scope(
    expected: &AuthScope,
    presented: &AuthScope,
    package: &Package,
    signer_class: KeyClass,
) -> Result<(), EndorsementError> {
    use EndorsementErrorKind as K;
    let e = &expected.ctx;
    let p = &presented.ctx;
    let checks = [
        (e.domain == p.domain, K::DomainMismatch),
        (e.journal == p.journal, K::JournalMismatch),
        (e.repo == p.repo, K::RepoMismatch),
        (e.target_log == p.target_log, K::LogMismatch),
        (e.policy_epoch == p.policy_epoch, K::EpochMismatch),
        (
            expected.event_type == presented.event_type,
            K::EventTypeMismatch,
        ),
        (expected.tag == presented.tag, K::TagMismatch),
        (expected.role == presented.role, K::RoleMismatch),
        (package.role == expected.role, K::RoleMismatch),
        (expected.parent == presented.parent, K::ParentMismatch),
        (
            expected.prior_policy == presented.prior_policy,
            K::PriorPolicyMismatch,
        ),
        (
            signer_class == expected.role.key_class(),
            K::KeyClassMismatch,
        ),
    ];
    for (ok, kind) in checks {
        if !ok {
            return Err(fail(kind, 0));
        }
    }
    expected.validate().map_err(|kind| fail(kind, 0))?;
    package.validate().map_err(|kind| fail(kind, 0))
}

fn push_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    // Callers bound every field well below u32::MAX before encoding.
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
}

fn push_opt_digest(out: &mut Vec<u8>, digest: Option<&Digest48>) {
    match digest {
        Some(digest) => push_bytes(out, digest.as_bytes()),
        None => push_bytes(out, &[]),
    }
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], EndorsementError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or(fail(EndorsementErrorKind::LengthOverflow, self.pos))?;
        let out = self
            .bytes
            .get(self.pos..end)
            .ok_or(fail(EndorsementErrorKind::Truncated, self.pos))?;
        self.pos = end;
        Ok(out)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], EndorsementError> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    fn u32(&mut self) -> Result<u32, EndorsementError> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    fn u64(&mut self) -> Result<u64, EndorsementError> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    fn bytes(&mut self, cap: usize) -> Result<&'a [u8], EndorsementError> {
        let at = self.pos;
        let len = usize::try_from(self.u32()?)
            .map_err(|_| fail(EndorsementErrorKind::LengthOverflow, at))?;
        let remaining = self.bytes.len().saturating_sub(self.pos);
        if len > cap || len > remaining {
            return Err(fail(EndorsementErrorKind::LengthOverflow, at));
        }
        self.take(len)
    }

    fn ctx(&mut self) -> Result<Ctx, EndorsementError> {
        let domain = AuthorityDomainId::from_array(self.array()?);
        let journal = LogId::from_array(self.array()?);
        let repo_at = self.pos;
        let repo = match self.bytes(RepoLogId::LEN)? {
            [] => None,
            raw => Some(
                RepoLogId::from_slice(raw)
                    .map_err(|_| fail(EndorsementErrorKind::BadRepoLength, repo_at))?,
            ),
        };
        let target_log = LogId::from_array(self.array()?);
        let policy_epoch = self.u64()?;
        Ok(Ctx {
            domain,
            journal,
            repo,
            target_log,
            policy_epoch,
        })
    }

    fn role(&mut self) -> Result<Role, EndorsementError> {
        let at = self.pos;
        Role::from_code(self.u64()?).ok_or(fail(EndorsementErrorKind::InvalidRole, at))
    }

    fn opt_digest(
        &mut self,
        bad: EndorsementErrorKind,
    ) -> Result<Option<Digest48>, EndorsementError> {
        let at = self.pos;
        match self.bytes(DIGEST48_LEN)? {
            [] => Ok(None),
            raw => Digest48::from_slice(raw)
                .map(Some)
                .map_err(|_| fail(bad, at)),
        }
    }

    fn package(&mut self) -> Result<Package, EndorsementError> {
        let start = self.pos;
        let role = self.role()?;
        let signer = Digest48::from_array(self.array()?);
        let alg_at = self.pos;
        let sig_alg = self.bytes(MAX_SIG_ALG_BYTES)?.to_vec();
        let sig_at = self.pos;
        let sig = self.bytes(MAX_SIGNATURE_BYTES)?.to_vec();
        let package = Package {
            role,
            signer,
            sig_alg,
            sig,
        };
        package.validate().map_err(|kind| {
            let at = match kind {
                EndorsementErrorKind::EmptySigAlg => alg_at,
                EndorsementErrorKind::EmptySignature => sig_at,
                _ => start,
            };
            fail(kind, at)
        })?;
        Ok(package)
    }

    fn finish(&self) -> Result<(), EndorsementError> {
        if self.pos == self.bytes.len() {
            Ok(())
        } else {
            Err(fail(EndorsementErrorKind::TrailingBytes, self.pos))
        }
    }
}

#[cfg(test)]
mod tests {
    // Feature: m4-server-core, AT-04/AT-14: scope/endorsement codec.
    use super::*;

    const TAG: &[u8] = b"policy/v2\0";

    fn d48(byte: u8) -> Digest48 {
        Digest48::from_array([byte; 48])
    }

    fn ctx(log: u8) -> Ctx {
        Ctx {
            domain: AuthorityDomainId::from_array([1; 16]),
            journal: LogId::from_array([2; 16]),
            repo: Some(RepoLogId::from_array([3; 16])),
            target_log: LogId::from_array([log; 16]),
            policy_epoch: 7,
        }
    }

    fn scope(log: u8) -> AuthScope {
        AuthScope {
            ctx: ctx(log),
            event_type: EventType::from_code(4).unwrap(),
            tag: TAG.to_vec(),
            role: Role::AdminApprove,
            parent: Some(d48(0x50)),
            prior_policy: Some(d48(0x60)),
        }
    }

    fn package(role: Role, signer: u8) -> Package {
        Package {
            role,
            signer: d48(signer),
            sig_alg: b"mldsa87".to_vec(),
            sig: vec![0xee; 8],
        }
    }

    fn genesis() -> AuthScope {
        AuthScope {
            ctx: Ctx {
                repo: None,
                policy_epoch: 0,
                ..ctx(4)
            },
            event_type: EventType::GENESIS,
            tag: b"genesis/v1\0".to_vec(),
            role: Role::OriginalSubject,
            parent: None,
            prior_policy: None,
        }
    }

    fn kind(
        result: Result<impl std::fmt::Debug, EndorsementError>,
    ) -> (EndorsementErrorKind, usize) {
        let err = result.unwrap_err();
        (err.kind, err.offset)
    }

    #[test]
    fn ctx_layout_and_roundtrip() {
        let bytes = ctx(4).encode();
        assert_eq!(bytes.len(), 16 + 16 + 4 + 16 + 16 + 8);
        assert_eq!(&bytes[32..36], &16u32.to_be_bytes());
        assert_eq!(Ctx::decode(&bytes).unwrap(), ctx(4));
        let domain_op = Ctx {
            repo: None,
            ..ctx(4)
        };
        let bytes = domain_op.encode();
        assert_eq!(&bytes[32..36], &0u32.to_be_bytes());
        assert_eq!(bytes.len(), 16 + 16 + 4 + 16 + 8);
        assert_eq!(Ctx::decode(&bytes).unwrap(), domain_op);
    }

    #[test]
    fn ctx_mutants_refuse_at_exact_offset() {
        let good = ctx(4).encode();
        // Repo length 15 is neither empty nor a full RepoLogId.
        let mut short_repo = good[..32].to_vec();
        short_repo.extend_from_slice(&15u32.to_be_bytes());
        short_repo.extend_from_slice(&[3; 15]);
        short_repo.extend_from_slice(&good[52..]);
        assert_eq!(
            kind(Ctx::decode(&short_repo)),
            (EndorsementErrorKind::BadRepoLength, 32)
        );
        let mut long = good.clone();
        long[32..36].copy_from_slice(&17u32.to_be_bytes());
        assert_eq!(
            kind(Ctx::decode(&long)),
            (EndorsementErrorKind::LengthOverflow, 32)
        );
        assert_eq!(
            kind(Ctx::decode(&good[..good.len() - 1])),
            (EndorsementErrorKind::Truncated, 68)
        );
        let mut trailing = good.clone();
        trailing.push(0);
        assert_eq!(
            kind(Ctx::decode(&trailing)),
            (EndorsementErrorKind::TrailingBytes, good.len())
        );
    }

    #[test]
    fn signing_input_layout() {
        let s = scope(4);
        let input = s.signing_input(&d48(0xaa), &d48(0xbb), b"payload").unwrap();
        let mut expected = AUTH_INPUT_PREFIX.to_vec();
        expected.extend_from_slice(&[0xaa; 48]);
        expected.extend_from_slice(&ctx(4).encode());
        expected.extend_from_slice(&4u64.to_be_bytes());
        expected.extend_from_slice(&(TAG.len() as u32).to_be_bytes());
        expected.extend_from_slice(TAG);
        expected.extend_from_slice(&3u64.to_be_bytes());
        expected.extend_from_slice(&[0xbb; 48]);
        expected.extend_from_slice(&7u32.to_be_bytes());
        expected.extend_from_slice(b"payload");
        expected.extend_from_slice(&48u32.to_be_bytes());
        expected.extend_from_slice(&[0x60; 48]);
        assert_eq!(input, expected);
        assert_eq!(&input[..11], b"ord/auth/1\0");
    }

    #[test]
    fn genesis_uses_empty_prior_and_epoch_zero() {
        let g = genesis();
        let input = g.signing_input(&d48(1), &d48(2), b"g").unwrap();
        assert!(input.ends_with(&0u32.to_be_bytes()));
        assert_eq!(AuthScope::decode(&g.encode().unwrap()).unwrap(), g);
        let bad_epoch = AuthScope {
            ctx: Ctx {
                policy_epoch: 1,
                ..g.ctx
            },
            ..g.clone()
        };
        assert_eq!(
            kind(bad_epoch.encode()).0,
            EndorsementErrorKind::GenesisShape
        );
        let with_prior = AuthScope {
            prior_policy: Some(d48(9)),
            ..g.clone()
        };
        assert_eq!(
            kind(with_prior.signing_input(&d48(1), &d48(2), b"g")).0,
            EndorsementErrorKind::GenesisShape
        );
        let no_parent = AuthScope {
            parent: None,
            ..scope(4)
        };
        assert_eq!(
            kind(no_parent.encode()).0,
            EndorsementErrorKind::MissingPrior
        );
    }

    #[test]
    fn foreign_log_with_same_key_and_payload_fails() {
        let home = scope(4);
        let foreign = scope(5);
        let key = d48(0xbb);
        let sh = d48(0xaa);
        let a = home.signing_input(&sh, &key, b"same payload").unwrap();
        let b = foreign.signing_input(&sh, &key, b"same payload").unwrap();
        assert_ne!(a, b, "log must be inside the signed bytes");
        let pkg = package(Role::AdminApprove, 0xbb);
        assert_eq!(check_scope(&home, &home, &pkg, KeyClass::Admin), Ok(()));
        let err = check_scope(&home, &foreign, &pkg, KeyClass::Admin).unwrap_err();
        assert_eq!(err.kind, EndorsementErrorKind::LogMismatch);
        assert_eq!(
            DomainError::from(err),
            DomainError::refused(RefusalReason::LogIdMismatch)
        );
        // Refusal changed nothing: the expected binding still accepts its own scope.
        assert_eq!(home, scope(4));
        assert_eq!(check_scope(&home, &home, &pkg, KeyClass::Admin), Ok(()));
    }

    #[test]
    fn every_scope_field_is_checked() {
        use EndorsementErrorKind as K;
        let expected = scope(4);
        let pkg = package(Role::AdminApprove, 0xbb);
        let mutants: Vec<(AuthScope, K)> = vec![
            (
                AuthScope {
                    ctx: Ctx {
                        domain: AuthorityDomainId::from_array([9; 16]),
                        ..ctx(4)
                    },
                    ..scope(4)
                },
                K::DomainMismatch,
            ),
            (
                AuthScope {
                    ctx: Ctx {
                        journal: LogId::from_array([9; 16]),
                        ..ctx(4)
                    },
                    ..scope(4)
                },
                K::JournalMismatch,
            ),
            (
                AuthScope {
                    ctx: Ctx {
                        repo: None,
                        ..ctx(4)
                    },
                    ..scope(4)
                },
                K::RepoMismatch,
            ),
            (
                AuthScope {
                    ctx: Ctx {
                        policy_epoch: 8,
                        ..ctx(4)
                    },
                    ..scope(4)
                },
                K::EpochMismatch,
            ),
            (
                AuthScope {
                    event_type: EventType::from_code(5).unwrap(),
                    ..scope(4)
                },
                K::EventTypeMismatch,
            ),
            (
                AuthScope {
                    tag: b"redaction/v1\0".to_vec(),
                    ..scope(4)
                },
                K::TagMismatch,
            ),
            (
                AuthScope {
                    role: Role::Proposer,
                    ..scope(4)
                },
                K::RoleMismatch,
            ),
            (
                AuthScope {
                    parent: Some(d48(0x51)),
                    ..scope(4)
                },
                K::ParentMismatch,
            ),
            (
                AuthScope {
                    prior_policy: Some(d48(0x61)),
                    ..scope(4)
                },
                K::PriorPolicyMismatch,
            ),
        ];
        for (presented, want) in mutants {
            let err = check_scope(&expected, &presented, &pkg, KeyClass::Admin).unwrap_err();
            assert_eq!(err.kind, want);
        }
        let wrong_role_pkg = package(Role::Proposer, 0xbb);
        assert_eq!(
            check_scope(&expected, &expected, &wrong_role_pkg, KeyClass::Admin)
                .unwrap_err()
                .kind,
            K::RoleMismatch
        );
        assert_eq!(
            check_scope(&expected, &expected, &pkg, KeyClass::Subject)
                .unwrap_err()
                .kind,
            K::KeyClassMismatch
        );
    }

    #[test]
    fn scope_roundtrip_and_decode_mutants() {
        let s = scope(4);
        let bytes = s.encode().unwrap();
        assert_eq!(AuthScope::decode(&bytes).unwrap(), s);
        let type_at = s.ctx.encode().len();
        assert_eq!(type_at, 76);
        assert_eq!(&bytes[type_at..type_at + 8], &4u64.to_be_bytes());

        let mut reserved = bytes.clone();
        reserved[type_at..type_at + 8].copy_from_slice(&9u64.to_be_bytes());
        assert_eq!(
            kind(AuthScope::decode(&reserved)),
            (EndorsementErrorKind::ReservedEventType, type_at)
        );
        let mut too_high = bytes.clone();
        too_high[type_at..type_at + 8].copy_from_slice(&13u64.to_be_bytes());
        assert_eq!(
            kind(AuthScope::decode(&too_high)),
            (EndorsementErrorKind::InvalidEventType, type_at)
        );

        let tag_at = type_at + 8;
        let role_at = tag_at + 4 + TAG.len();
        let mut no_nul = bytes.clone();
        no_nul[role_at - 1] = b'x';
        assert_eq!(
            kind(AuthScope::decode(&no_nul)),
            (EndorsementErrorKind::BadTag, tag_at)
        );
        let mut inner_nul = bytes.clone();
        inner_nul[tag_at + 4] = 0;
        assert_eq!(
            kind(AuthScope::decode(&inner_nul)),
            (EndorsementErrorKind::BadTag, tag_at)
        );

        for bad in [0u64, 10, 12] {
            let mut role = bytes.clone();
            role[role_at..role_at + 8].copy_from_slice(&bad.to_be_bytes());
            assert_eq!(
                kind(AuthScope::decode(&role)),
                (EndorsementErrorKind::InvalidRole, role_at),
                "role {bad}"
            );
        }

        let parent_at = role_at + 8;
        let mut parent = bytes[..parent_at].to_vec();
        parent.extend_from_slice(&20u32.to_be_bytes());
        parent.extend_from_slice(&[0x50; 20]);
        parent.extend_from_slice(&bytes[parent_at + 52..]);
        assert_eq!(
            kind(AuthScope::decode(&parent)),
            (EndorsementErrorKind::BadParentLength, parent_at)
        );
        let prior_at = parent_at + 52;
        let mut prior = bytes[..prior_at].to_vec();
        prior.extend_from_slice(&1u32.to_be_bytes());
        prior.push(0x60);
        assert_eq!(
            kind(AuthScope::decode(&prior)),
            (EndorsementErrorKind::BadPriorPolicyLength, prior_at)
        );
        assert_eq!(
            kind(AuthScope::decode(&bytes[..prior_at + 2])),
            (EndorsementErrorKind::Truncated, prior_at)
        );
        let mut trailing = bytes.clone();
        trailing.push(1);
        assert_eq!(
            kind(AuthScope::decode(&trailing)),
            (EndorsementErrorKind::TrailingBytes, bytes.len())
        );
    }

    #[test]
    fn package_roundtrip_and_mutants() {
        let p = package(Role::ScopedArtifactPromotion, 7);
        let bytes = p.encode().unwrap();
        assert_eq!(&bytes[..8], &9u64.to_be_bytes());
        assert_eq!(&bytes[8..56], &[7; 48]);
        assert_eq!(Package::decode(&bytes).unwrap(), p);

        let mut reserved = bytes.clone();
        reserved[..8].copy_from_slice(&10u64.to_be_bytes());
        assert_eq!(
            kind(Package::decode(&reserved)),
            (EndorsementErrorKind::InvalidRole, 0)
        );
        let mut empty_alg = bytes[..56].to_vec();
        empty_alg.extend_from_slice(&0u32.to_be_bytes());
        empty_alg.extend_from_slice(&bytes[56 + 4 + 7..]);
        assert_eq!(
            kind(Package::decode(&empty_alg)),
            (EndorsementErrorKind::EmptySigAlg, 56)
        );
        let mut empty_sig = bytes[..67].to_vec();
        empty_sig.extend_from_slice(&0u32.to_be_bytes());
        assert_eq!(
            kind(Package::decode(&empty_sig)),
            (EndorsementErrorKind::EmptySignature, 67)
        );
        let mut huge = bytes.clone();
        huge[67..71].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(
            kind(Package::decode(&huge)),
            (EndorsementErrorKind::LengthOverflow, 67)
        );
        let mut long_alg = bytes.clone();
        long_alg[56..60].copy_from_slice(&65u32.to_be_bytes());
        assert_eq!(
            kind(Package::decode(&long_alg)),
            (EndorsementErrorKind::LengthOverflow, 56)
        );
    }

    #[test]
    fn package_list_order_and_duplicates() {
        let sorted = vec![
            package(Role::OriginalSubject, 9),
            package(Role::AdminApprove, 1),
            package(Role::AdminApprove, 2),
        ];
        let bytes = encode_packages(&sorted).unwrap();
        assert_eq!(&bytes[..4], &3u32.to_be_bytes());
        assert_eq!(decode_packages(&bytes).unwrap(), sorted);
        assert!(decode_packages(&0u32.to_be_bytes()).unwrap().is_empty());

        let unsorted = vec![sorted[1].clone(), sorted[0].clone()];
        assert_eq!(
            kind(encode_packages(&unsorted)).0,
            EndorsementErrorKind::UnsortedPackages
        );
        let dup = vec![sorted[1].clone(), sorted[1].clone()];
        assert_eq!(
            kind(encode_packages(&dup)).0,
            EndorsementErrorKind::DuplicatePackage
        );

        let one = sorted[0].encode().unwrap();
        let two = sorted[1].encode().unwrap();
        let mut wire = 2u32.to_be_bytes().to_vec();
        wire.extend_from_slice(&two);
        wire.extend_from_slice(&one);
        assert_eq!(
            kind(decode_packages(&wire)),
            (EndorsementErrorKind::UnsortedPackages, 4 + two.len())
        );
        let mut wire = 2u32.to_be_bytes().to_vec();
        wire.extend_from_slice(&two);
        wire.extend_from_slice(&two);
        assert_eq!(
            kind(decode_packages(&wire)),
            (EndorsementErrorKind::DuplicatePackage, 4 + two.len())
        );
        let mut short = 2u32.to_be_bytes().to_vec();
        short.extend_from_slice(&one);
        assert_eq!(
            kind(decode_packages(&short)),
            (EndorsementErrorKind::Truncated, 4 + one.len())
        );
        assert_eq!(
            kind(decode_packages(&65u32.to_be_bytes())),
            (EndorsementErrorKind::LengthOverflow, 0)
        );
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert_eq!(
            kind(decode_packages(&trailing)),
            (EndorsementErrorKind::TrailingBytes, bytes.len())
        );
    }

    #[test]
    fn role_and_event_tables() {
        for code in 0..=12u64 {
            let role = Role::from_code(code);
            assert_eq!(role.is_some(), !matches!(code, 0 | 10 | 12), "role {code}");
            if let Some(role) = role {
                assert_eq!(role.code(), code);
            }
            let event = EventType::from_code(code);
            assert_eq!(event.is_ok(), code != 9, "event {code}");
        }
        assert_eq!(Role::ScopedArtifactPromotion.key_class(), KeyClass::Release);
        assert_eq!(Role::PredecessorLog.key_class(), KeyClass::Log);
    }
}
