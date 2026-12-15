//! Canonical error classes, refusal reasons and failure types.
//!
//! These types deliberately carry no operating-system error text, network
//! address, key material or wall-clock observation. Adapters may keep that
//! detail in their own logs; the core boundary needs deterministic, comparable
//! values.

use std::error::Error;
use std::fmt;

/// The broad, stable class of a domain error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ErrorClass {
    /// Input failed a structural or semantic validation rule.
    InvalidInput,
    /// Two otherwise well-formed values conflict.
    Conflict,
    /// A signer, key or policy is not authorized for the requested operation.
    Authorization,
    /// A configured policy refused the request.
    Policy,
    /// A configured byte, count or concurrency bound would be exceeded.
    ResourceExhausted,
    /// Storage did not complete or failed its comparison preconditions.
    Storage,
    /// Signing did not produce a verified package.
    Signing,
    /// An adapter or backend failed outside the core's control.
    Backend,
    /// Another operation owns the required in-flight slot.
    Busy,
    /// The operation was explicitly cancelled.
    Cancelled,
    /// The operation reached its logical deadline.
    Timeout,
    /// A core invariant was violated.
    Internal,
}

impl ErrorClass {
    /// Stable machine-readable code.
    pub fn code(self) -> &'static str {
        match self {
            Self::InvalidInput => "ERR_INVALID_INPUT",
            Self::Conflict => "ERR_CONFLICT",
            Self::Authorization => "ERR_AUTHORIZATION",
            Self::Policy => "ERR_POLICY",
            Self::ResourceExhausted => "ERR_RESOURCE_EXHAUSTED",
            Self::Storage => "ERR_STORAGE",
            Self::Signing => "ERR_SIGNING",
            Self::Backend => "ERR_BACKEND",
            Self::Busy => "ERR_BUSY",
            Self::Cancelled => "ERR_CANCELLED",
            Self::Timeout => "ERR_TIMEOUT",
            Self::Internal => "ERR_INTERNAL",
        }
    }
}

impl fmt::Display for ErrorClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

/// A closed set of canonical reasons the core refuses work before dispatch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RefusalReason {
    /// Input is malformed or internally inconsistent.
    MalformedInput,
    /// Two configurations bind the same identifier to different authority domains.
    AuthorityDomainMismatch,
    /// Two configurations bind the same identifier to different repository logs.
    RepoLogMismatch,
    /// Two configurations bind the same repository log slot to different log IDs.
    LogIdMismatch,
    /// Two configurations bind the same identifier to different log kinds.
    LogKindMismatch,
    /// Two configurations bind the same identifier to different genesis pins.
    GenesisPinMismatch,
    /// Two configurations bind the same identifier to different authority eras.
    AuthorityEraMismatch,
    /// Two configurations bind the same identifier to different profile sets.
    ProfileSetMismatch,
    /// A profile set must contain at least one profile.
    EmptyProfileSet,
    /// No validated log configuration exists for the requested repository log.
    UnknownLog,
    /// No active or remembered operation exists for the supplied operation ID.
    UnknownOperation,
    /// A terminal operation was completed again.
    DuplicateCompletion,
    /// An effect completion does not match the operation's current stage.
    EffectOutcomeMismatch,
    /// A signing request ID was reused with different purpose or message bytes.
    ConflictingRequestId,
    /// A new request would blindly retry an operation whose prior outcome is unknown.
    UnknownOutcomeRetry,
    /// A root already has an in-flight signing operation.
    InFlightConflict,
    /// A caller attempted to use a log signer as a sign-arbitrary oracle.
    SignArbitraryPayload,
    /// Time tier 2 is reserved and must not be accepted from a signed declaration.
    ReservedTimeTier,
    /// A verifier output-only time tier was presented as a signed declaration.
    OutputOnlyTimeTierSigned,
    /// Wall-clock input was consulted while evaluating historical replay.
    WallTimeOnHistoricalReplay,
    /// A storage path is absolute, empty where a file is required, or contains traversal.
    InvalidStoragePath,
    /// A configured byte, count, capacity or integer bound would be exceeded.
    BoundExceeded,
    /// Logical scheduler time moved backwards.
    SchedulerTimeRegression,
    /// A real signing adapter has not been configured.
    UnconfiguredAdapter,
    /// Policy requires strict hardware backing but the adapter did not attest it.
    StrictHardwareRequired,
    /// Secret key bytes do not have the shape required by their typed key variant.
    MalformedSecret,
    /// A verified package is malformed or does not match the request that produced it.
    InvalidSignaturePackage,
    /// The requested capability is not available in this build or configuration.
    CapabilityUnavailable,
    /// No signed Land grant allows this path.
    PolicyDefaultDeny,
    /// A signed Land hard-deny grant covers this path.
    PolicyHardDeny,
    /// A legacy v1 record was offered as new authority after the signed cutover.
    LegacyAuthorityWrite,
    /// A legacy v1 record outside the signed historical cut was offered as a grace write.
    LegacyGracePeriodWrite,
    /// Migration after cutover lacks a verified fresh v2 proof of possession.
    MissingV2ProofOfPossession,
    /// Migration after cutover lacks a dated scoped delegation/v2 grant.
    MissingV2Grant,
    /// Migration after cutover lacks approval under the current signed policy.
    MissingMigrationApproval,
    /// An undated legacy v1 enrollment was used to authorize a post-cutover write.
    UndatedLegacyKey,
    /// A legacy local grant or workload label was promoted into server authority.
    LegacyLocalGrant,
}

impl RefusalReason {
    /// Stable machine-readable code.
    pub fn code(self) -> &'static str {
        match self {
            Self::MalformedInput => "ERR_MALFORMED_INPUT",
            Self::AuthorityDomainMismatch => "ERR_AUTHORITY_DOMAIN_MISMATCH",
            Self::RepoLogMismatch => "ERR_REPO_LOG_MISMATCH",
            Self::LogIdMismatch => "ERR_LOG_ID_MISMATCH",
            Self::LogKindMismatch => "ERR_LOG_KIND_MISMATCH",
            Self::GenesisPinMismatch => "ERR_GENESIS_PIN_MISMATCH",
            Self::AuthorityEraMismatch => "ERR_AUTHORITY_ERA_MISMATCH",
            Self::ProfileSetMismatch => "ERR_PROFILE_SET_MISMATCH",
            Self::EmptyProfileSet => "ERR_EMPTY_PROFILE_SET",
            Self::UnknownLog => "ERR_UNKNOWN_LOG",
            Self::UnknownOperation => "ERR_UNKNOWN_OPERATION",
            Self::DuplicateCompletion => "ERR_DUPLICATE_COMPLETION",
            Self::EffectOutcomeMismatch => "ERR_EFFECT_OUTCOME_MISMATCH",
            Self::ConflictingRequestId => "ERR_CONFLICTING_REQUEST_ID",
            Self::UnknownOutcomeRetry => "ERR_UNKNOWN_OUTCOME_RETRY",
            Self::InFlightConflict => "ERR_IN_FLIGHT_CONFLICT",
            Self::SignArbitraryPayload => "ERR_SIGN_ARBITRARY_PAYLOAD",
            Self::ReservedTimeTier => "ERR_RESERVED_TIME_TIER",
            Self::OutputOnlyTimeTierSigned => "ERR_OUTPUT_ONLY_TIME_TIER_SIGNED",
            Self::WallTimeOnHistoricalReplay => "ERR_WALL_TIME_ON_HISTORICAL_REPLAY",
            Self::InvalidStoragePath => "ERR_INVALID_STORAGE_PATH",
            Self::BoundExceeded => "ERR_BOUND_EXCEEDED",
            Self::SchedulerTimeRegression => "ERR_SCHEDULER_TIME_REGRESSION",
            Self::UnconfiguredAdapter => "ERR_UNCONFIGURED_ADAPTER",
            Self::StrictHardwareRequired => "ERR_STRICT_HARDWARE_REQUIRED",
            Self::MalformedSecret => "ERR_MALFORMED_SECRET",
            Self::InvalidSignaturePackage => "ERR_INVALID_SIGNATURE_PACKAGE",
            Self::CapabilityUnavailable => "ERR_CAPABILITY_UNAVAILABLE",
            Self::PolicyDefaultDeny => "ERR_CONFLICT_DEFAULT_DENY",
            Self::PolicyHardDeny => "ERR_CONFLICT_HARD_DENY",
            Self::LegacyAuthorityWrite => "ERR_LEGACY_AUTHORITY_WRITE",
            Self::LegacyGracePeriodWrite => "ERR_LEGACY_GRACE_PERIOD_WRITE",
            Self::MissingV2ProofOfPossession => "ERR_MISSING_V2_POP",
            Self::MissingV2Grant => "ERR_MISSING_V2_GRANT",
            Self::MissingMigrationApproval => "ERR_MISSING_MIGRATION_APPROVAL",
            Self::UndatedLegacyKey => "ERR_UNDATED_LEGACY_KEY",
            Self::LegacyLocalGrant => "ERR_LEGACY_LOCAL_GRANT",
        }
    }

    /// The broad class this refusal belongs to.
    pub fn class(self) -> ErrorClass {
        match self {
            Self::MalformedInput
            | Self::EmptyProfileSet
            | Self::InvalidStoragePath
            | Self::SchedulerTimeRegression
            | Self::MalformedSecret
            | Self::InvalidSignaturePackage => ErrorClass::InvalidInput,
            Self::AuthorityDomainMismatch
            | Self::RepoLogMismatch
            | Self::LogIdMismatch
            | Self::LogKindMismatch
            | Self::GenesisPinMismatch
            | Self::AuthorityEraMismatch
            | Self::ProfileSetMismatch
            | Self::DuplicateCompletion
            | Self::EffectOutcomeMismatch
            | Self::ConflictingRequestId => ErrorClass::Conflict,
            Self::UnknownLog | Self::UnknownOperation => ErrorClass::InvalidInput,
            Self::UnknownOutcomeRetry
            | Self::SignArbitraryPayload
            | Self::ReservedTimeTier
            | Self::OutputOnlyTimeTierSigned
            | Self::WallTimeOnHistoricalReplay
            | Self::UnconfiguredAdapter
            | Self::StrictHardwareRequired
            | Self::CapabilityUnavailable
            | Self::PolicyDefaultDeny
            | Self::PolicyHardDeny
            | Self::LegacyAuthorityWrite
            | Self::LegacyGracePeriodWrite
            | Self::LegacyLocalGrant => ErrorClass::Policy,
            Self::MissingV2ProofOfPossession
            | Self::MissingV2Grant
            | Self::MissingMigrationApproval
            | Self::UndatedLegacyKey => ErrorClass::Authorization,
            Self::InFlightConflict => ErrorClass::Busy,
            Self::BoundExceeded => ErrorClass::ResourceExhausted,
        }
    }
}

impl fmt::Display for RefusalReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

/// The kind of failure reported by an effect or signing backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum BackendErrorKind {
    /// The backend is unavailable or disconnected.
    Unavailable,
    /// The backend violated the typed boundary protocol.
    ProtocolViolation,
    /// The backend's persistent or in-memory state is corrupt.
    CorruptedState,
    /// The backend rejected the request without performing it.
    Rejected,
    /// The backend lacks enough capacity to perform the request.
    CapacityExceeded,
    /// The backend failed in a way not described more precisely at this boundary.
    Unknown,
}

impl BackendErrorKind {
    /// Stable machine-readable code.
    pub fn code(self) -> &'static str {
        match self {
            Self::Unavailable => "ERR_BACKEND_UNAVAILABLE",
            Self::ProtocolViolation => "ERR_BACKEND_PROTOCOL_VIOLATION",
            Self::CorruptedState => "ERR_BACKEND_CORRUPTED_STATE",
            Self::Rejected => "ERR_BACKEND_REJECTED",
            Self::CapacityExceeded => "ERR_BACKEND_CAPACITY_EXCEEDED",
            Self::Unknown => "ERR_BACKEND_UNKNOWN",
        }
    }
}

/// A deterministic backend error. `detail`, when present, must be static and
/// must not contain secrets, bearer tokens, hostnames controlled by a caller,
/// or wall-clock observations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct BackendError {
    kind: BackendErrorKind,
    detail: Option<&'static str>,
}

impl BackendError {
    /// Creates a backend error with no detail.
    pub const fn new(kind: BackendErrorKind) -> Self {
        Self { kind, detail: None }
    }

    /// Creates a backend error with static non-secret detail.
    pub const fn with_detail(kind: BackendErrorKind, detail: &'static str) -> Self {
        Self {
            kind,
            detail: Some(detail),
        }
    }

    /// The backend error kind.
    pub fn kind(&self) -> BackendErrorKind {
        self.kind
    }

    /// Static non-secret detail, when supplied.
    pub fn detail(&self) -> Option<&'static str> {
        self.detail
    }
}

impl fmt::Display for BackendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.kind.code())?;
        if let Some(detail) = self.detail {
            write!(f, ": {detail}")?;
        }
        Ok(())
    }
}

impl Error for BackendError {}

/// A storage failure independent of any host operating-system error type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum StorageFailure {
    /// The named object does not exist.
    NotFound,
    /// The named object already exists and the operation required absence.
    AlreadyExists,
    /// The object's generation is not the generation named by the caller.
    GenerationMismatch {
        /// Generation supplied by the caller.
        expected: u64,
        /// Generation observed by the storage adapter.
        actual: u64,
    },
    /// The object's fence token is not the token named by the caller.
    FenceMismatch {
        /// Fence token supplied by the caller.
        expected: u64,
        /// Fence token observed by the storage adapter.
        actual: u64,
    },
    /// A random-access read starts beyond the end of the object.
    OutOfRange,
    /// The path is structurally unsuitable for the requested storage operation.
    InvalidPath,
    /// A configured storage byte or path bound was exceeded.
    BoundsExceeded,
    /// The adapter's authorization policy denied access.
    PermissionDenied,
    /// Stored bytes or metadata failed an integrity or consistency check.
    Corrupted,
    /// Storage is busy with another operation.
    Busy,
    /// The storage operation was cancelled.
    Cancelled,
    /// The storage operation reached its deadline.
    Timeout,
    /// The storage backend failed.
    Backend(BackendError),
}

impl StorageFailure {
    /// Stable machine-readable code.
    pub fn code(self) -> &'static str {
        match self {
            Self::NotFound => "ERR_STORAGE_NOT_FOUND",
            Self::AlreadyExists => "ERR_STORAGE_ALREADY_EXISTS",
            Self::GenerationMismatch { .. } => "ERR_STORAGE_GENERATION_MISMATCH",
            Self::FenceMismatch { .. } => "ERR_STORAGE_FENCE_MISMATCH",
            Self::OutOfRange => "ERR_STORAGE_OUT_OF_RANGE",
            Self::InvalidPath => "ERR_STORAGE_INVALID_PATH",
            Self::BoundsExceeded => "ERR_STORAGE_BOUNDS_EXCEEDED",
            Self::PermissionDenied => "ERR_STORAGE_PERMISSION_DENIED",
            Self::Corrupted => "ERR_STORAGE_CORRUPTED",
            Self::Busy => "ERR_BUSY",
            Self::Cancelled => "ERR_CANCELLED",
            Self::Timeout => "ERR_TIMEOUT",
            Self::Backend(error) => error.kind().code(),
        }
    }

    /// The broad class of this failure.
    pub fn class(self) -> ErrorClass {
        match self {
            Self::Busy => ErrorClass::Busy,
            Self::Cancelled => ErrorClass::Cancelled,
            Self::Timeout => ErrorClass::Timeout,
            Self::Backend(_) => ErrorClass::Backend,
            Self::BoundsExceeded => ErrorClass::ResourceExhausted,
            Self::NotFound
            | Self::AlreadyExists
            | Self::GenerationMismatch { .. }
            | Self::FenceMismatch { .. }
            | Self::OutOfRange
            | Self::InvalidPath
            | Self::PermissionDenied
            | Self::Corrupted => ErrorClass::Storage,
        }
    }
}

impl fmt::Display for StorageFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl Error for StorageFailure {}

/// The canonical failure union for root and log signing.
///
/// `UnknownOutcome` means the backend may or may not have produced and
/// consumed a signature. It is not a transient error and must never trigger a
/// blind retry of the same purpose and digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SignFailure {
    /// The key has no signatures remaining.
    Exhausted,
    /// Policy refused the request before backend dispatch.
    PolicyDenied(RefusalReason),
    /// The backend outcome is unknown; the signature may exist.
    UnknownOutcome,
    /// The backend definitively failed without an unknown signing outcome.
    BackendError(BackendError),
}

impl SignFailure {
    /// Stable machine-readable code.
    pub fn code(self) -> &'static str {
        match self {
            Self::Exhausted => "ERR_SIGNING_KEY_EXHAUSTED",
            Self::PolicyDenied(reason) => reason.code(),
            Self::UnknownOutcome => "ERR_UNKNOWN_SIGNING_OUTCOME",
            Self::BackendError(error) => error.kind().code(),
        }
    }

    /// The broad error class.
    pub fn class(self) -> ErrorClass {
        match self {
            Self::Exhausted => ErrorClass::ResourceExhausted,
            Self::PolicyDenied(reason) => reason.class(),
            Self::UnknownOutcome | Self::BackendError(_) => ErrorClass::Signing,
        }
    }
}

impl fmt::Display for SignFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl Error for SignFailure {}

/// The specific kind of conflict between two otherwise well-formed values.
///
/// The broad class remains [`ErrorClass::Conflict`]. Kinds carry the stable
/// public reason so adapters can apply kind-specific status mappings, such as
/// the approved 422 mapping for an idempotency-token payload mismatch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ConflictKind {
    /// An already-indexed request token was presented with a different payload.
    TokenPayloadMismatch,
    /// A signed merge resolution refers to stale conflict evidence or pre-state.
    StaleMergeResolution,
}

impl ConflictKind {
    /// Stable machine-readable code.
    pub fn code(self) -> &'static str {
        match self {
            Self::TokenPayloadMismatch => "ERR_TOKEN_PAYLOAD_MISMATCH",
            Self::StaleMergeResolution => "ERR_CONFLICT_STALE_RESOLUTION",
        }
    }

    /// The broad canonical class.
    pub const fn class(self) -> ErrorClass {
        ErrorClass::Conflict
    }
}

impl fmt::Display for ConflictKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl Error for ConflictKind {}

/// Canonical errors returned by the sans-I/O core reducer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DomainError {
    /// Another operation owns the single in-flight slot.
    Busy,
    /// The operation has been cancelled.
    Cancelled,
    /// The operation reached its logical deadline.
    Timeout,
    /// The core refused the event before dispatching an effect.
    Refused(RefusalReason),
    /// Two otherwise well-formed values conflict.
    Conflict(ConflictKind),
    /// A storage completion reported failure.
    Storage(StorageFailure),
    /// A signing completion reported failure.
    Sign(SignFailure),
}

impl DomainError {
    /// Convenience constructor for a refusal.
    pub const fn refused(reason: RefusalReason) -> Self {
        Self::Refused(reason)
    }

    /// The broad canonical class.
    pub fn class(self) -> ErrorClass {
        match self {
            Self::Busy => ErrorClass::Busy,
            Self::Cancelled => ErrorClass::Cancelled,
            Self::Timeout => ErrorClass::Timeout,
            Self::Refused(reason) => reason.class(),
            Self::Conflict(kind) => kind.class(),
            Self::Storage(failure) => failure.class(),
            Self::Sign(failure) => failure.class(),
        }
    }

    /// Stable machine-readable error code.
    pub fn code(self) -> &'static str {
        match self {
            Self::Busy => "ERR_BUSY",
            Self::Cancelled => "ERR_CANCELLED",
            Self::Timeout => "ERR_TIMEOUT",
            Self::Refused(reason) => reason.code(),
            Self::Conflict(kind) => kind.code(),
            Self::Storage(failure) => failure.code(),
            Self::Sign(failure) => failure.code(),
        }
    }
}

impl fmt::Display for DomainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl Error for DomainError {}

impl From<StorageFailure> for DomainError {
    fn from(value: StorageFailure) -> Self {
        Self::Storage(value)
    }
}

impl From<SignFailure> for DomainError {
    fn from(value: SignFailure) -> Self {
        Self::Sign(value)
    }
}
