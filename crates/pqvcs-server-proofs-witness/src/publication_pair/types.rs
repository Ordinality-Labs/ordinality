use aws_lc_rs::digest;

use std::error::Error;
use std::fmt;

use pqvcs_server_error::error::StorageFailure;
use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::rec_codec::{HashAlg, RecordError, TypedId};
use pqvcs_server_foundation::storage::StoragePath;
use pqvcs_server_foundation::wire::WireError;
use pqvcs_server_identity::checkpoint_v2::{self, CheckpointPin};
use pqvcs_server_ops_core::envelope_v2::NativeHash;

/// Maximum bytes in one checkpoint leaf (requirement 7.1).
pub const MAX_PUBLICATION_LEAF_BYTES: usize = 65_535;
/// Maximum number of power-of-two frontier hashes needed for a `u64` tree size.
pub const MAX_FRONTIER_HASHES: usize = 64;
/// Maximum bytes of the mutable pair-state object.
pub const MAX_PUBLICATION_STATE_BYTES: usize = 262_144;
/// Maximum bytes of the advertised publication head.
pub const MAX_PUBLICATION_HEAD_BYTES: usize = 65_536;
/// Default coverage interval delta from requirement 7.1.
pub const DEFAULT_COVERAGE_DELTA_MS: u64 = 86_400_000;

pub(super) const STATE_TAG: &[u8] = b"pqvcs/publication-pair-state/v1\0";
pub(super) const HEAD_TAG: &[u8] = b"pqvcs/publication-head/v1\0";
pub(super) const LEAF_PREFIX: u8 = 0x00;
pub(super) const NODE_PREFIX: u8 = 0x01;

pub(super) fn sha256(bytes: &[u8]) -> Vec<u8> {
    digest::digest(&digest::SHA256, bytes).as_ref().to_vec()
}

pub(super) fn alg(native: NativeHash) -> HashAlg {
    match native {
        NativeHash::Sha384 => HashAlg::Sha384,
        NativeHash::Sha512 => HashAlg::Sha512,
    }
}

pub(super) fn native(native_hash: &[u8]) -> Option<NativeHash> {
    match native_hash {
        b"sha384" => Some(NativeHash::Sha384),
        b"sha512" => Some(NativeHash::Sha512),
        _ => None,
    }
}

pub(super) fn typed(native: NativeHash, digest: Vec<u8>) -> TypedId {
    TypedId {
        alg: alg(native),
        digest,
    }
}

pub(super) fn typed_from_checkpoint(
    native: NativeHash,
    value: &(Vec<u8>, Vec<u8>),
) -> Option<TypedId> {
    if value.0 == alg(native).name() && value.1.len() == alg(native).width() {
        Some(typed(native, value.1.clone()))
    } else {
        None
    }
}

/// Fixed publication cadence derived from the configured coverage interval.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublicationCadence {
    delta_ms: u64,
    freshness_deadline_ms: u64,
    coverage_deadline_ms: u64,
    tick_interval_ms: u64,
}

impl PublicationCadence {
    /// Derives `T=floor(delta/4)`, `M=min(900000,T)` and
    /// `h=min(60000,max(1,floor(min(T,M)/2)))`. A delta too small to leave a
    /// nonempty half-deadline is not a valid startup configuration.
    #[allow(clippy::arithmetic_side_effects)]
    pub fn new(delta_ms: u64) -> Result<Self, PublicationPairError> {
        let freshness_deadline_ms = delta_ms / 4;
        let coverage_deadline_ms = freshness_deadline_ms.min(900_000);
        let half = freshness_deadline_ms.min(coverage_deadline_ms) / 2;
        let tick_interval_ms = half.clamp(1, 60_000);
        if delta_ms == 0 || freshness_deadline_ms < 2 || tick_interval_ms == 0 {
            return Err(PublicationPairError::InvalidConfig("cadence"));
        }
        Ok(Self {
            delta_ms,
            freshness_deadline_ms,
            coverage_deadline_ms,
            tick_interval_ms,
        })
    }

    /// Requirement-default cadence.
    pub fn default_delta() -> Result<Self, PublicationPairError> {
        Self::new(DEFAULT_COVERAGE_DELTA_MS)
    }

    /// Configured coverage interval delta.
    pub const fn delta_ms(self) -> u64 {
        self.delta_ms
    }

    /// Freshness deadline `T`.
    pub const fn freshness_deadline_ms(self) -> u64 {
        self.freshness_deadline_ms
    }

    /// Coverage deadline `M`.
    pub const fn coverage_deadline_ms(self) -> u64 {
        self.coverage_deadline_ms
    }

    /// Fixed logical tick interval `h`.
    pub const fn tick_interval_ms(self) -> u64 {
        self.tick_interval_ms
    }
}

/// External pins for the identity/journal pair lane of one private domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicationPins {
    /// Identity anchor log pin.
    pub identity: CheckpointPin,
    /// Dependent authority-journal log pin.
    pub dependent: CheckpointPin,
    /// Exact isolated C2SP origin bytes.
    pub origin: Vec<u8>,
    /// Native hash for this publication tree.
    pub native: NativeHash,
    /// Enabled checkpoint signing profiles.
    pub profiles: ProfileSet,
}

impl PublicationPins {
    /// Validates the closed shape of the pins.
    pub fn check(&self) -> Result<(), PublicationPairError> {
        if self.identity.kind != checkpoint_v2::CheckpointKind::Identity {
            return Err(PublicationPairError::InvalidConfig("identity.kind"));
        }
        if self.dependent.kind != checkpoint_v2::CheckpointKind::AuthorityJournal {
            return Err(PublicationPairError::InvalidConfig("dependent.kind"));
        }
        if self.identity.domain != self.dependent.domain {
            return Err(PublicationPairError::InvalidConfig("domain"));
        }
        if self.identity.log == self.dependent.log {
            return Err(PublicationPairError::InvalidConfig("logs.alias"));
        }
        if self.origin.is_empty() || self.origin.len() > 1024 {
            return Err(PublicationPairError::InvalidConfig("origin"));
        }
        Ok(())
    }
}

/// Caller-authenticated journal/identity cut sampled from durable state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicationCut {
    /// Authority journal tree size.
    pub cut_size: u64,
    /// Authority journal root at `cut_size`.
    pub cut_root: TypedId,
    /// Identity tree size.
    pub identity_size: u64,
    /// Identity root at `identity_size`.
    pub identity_root: TypedId,
}

/// Exact pair payload input. Signatures are carried inside the checkpoint
/// payload's signed header but signature verification is outside this module.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublicationPairInput<'a> {
    /// Canonical checkpoint/v2 bytes for the identity anchor.
    pub anchor_payload: &'a [u8],
    /// Canonical checkpoint/v2 bytes for the dependent journal checkpoint.
    pub dependent_payload: &'a [u8],
    /// Durable cut both checkpoints must bind.
    pub cut: &'a PublicationCut,
}

/// Why a fresh pair is being published.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PublicationCause {
    /// A dependent authority event requires a pair.
    DependentActivity,
    /// The fixed idle tick fired. Logical time must equal the scheduled tick.
    IdleTick,
}

/// Storage object layout for one isolated publication tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicationPaths {
    state: StoragePath,
    head: StoragePath,
    leaf_directory: StoragePath,
}

impl PublicationPaths {
    /// Constructs distinct object paths. `leaf_directory` may be storage root.
    pub fn new(
        state: StoragePath,
        head: StoragePath,
        leaf_directory: StoragePath,
    ) -> Result<Self, PublicationPairError> {
        if state.is_root()
            || head.is_root()
            || state == head
            || state == leaf_directory
            || head == leaf_directory
        {
            return Err(PublicationPairError::InvalidConfig("paths.alias"));
        }
        let paths = Self {
            state,
            head,
            leaf_directory,
        };
        let leaf_zero = paths.leaf_path(0)?;
        let _subtree_probe = paths.subtree_path(0, 2)?;
        if paths_overlap(paths.state(), &leaf_zero)
            || paths_overlap(paths.head(), &leaf_zero)
            || aliases_leaf_path(paths.state(), &paths.leaf_directory)
            || aliases_leaf_path(paths.head(), &paths.leaf_directory)
            || paths_overlap(paths.state(), paths.head())
            || paths_overlap(paths.state(), &paths.leaf_directory)
            || paths_overlap(paths.head(), &paths.leaf_directory)
        {
            return Err(PublicationPairError::InvalidConfig("paths.alias"));
        }
        Ok(paths)
    }

    /// Mutable pair-state object.
    pub const fn state(&self) -> &StoragePath {
        &self.state
    }

    /// Mutable advertised head object.
    pub const fn head(&self) -> &StoragePath {
        &self.head
    }

    /// Immutable leaf object for a zero-based publication position.
    pub fn leaf_path(&self, position: u64) -> Result<StoragePath, PublicationPairError> {
        let mut bytes = self.leaf_directory.as_bytes();
        if !bytes.is_empty() {
            bytes.push(b'/');
        }
        bytes.extend_from_slice(format!("{position:016x}").as_bytes());
        StoragePath::parse(&bytes).map_err(|_| PublicationPairError::InvalidConfig("paths.leaf"))
    }

    /// Immutable interior subtree hash for an aligned power-of-two publication range.
    pub fn subtree_path(
        &self,
        start: u64,
        width: u64,
    ) -> Result<StoragePath, PublicationPairError> {
        if width < 2 || !width.is_power_of_two() || !start.is_multiple_of(width) {
            return Err(PublicationPairError::InvalidConfig("paths.subtree"));
        }
        let mut bytes = self.leaf_directory.as_bytes();
        if !bytes.is_empty() {
            bytes.push(b'/');
        }
        bytes.extend_from_slice(format!("nodes/{start:016x}-{width:016x}").as_bytes());
        StoragePath::parse(&bytes).map_err(|_| PublicationPairError::InvalidConfig("paths.subtree"))
    }
}

fn paths_overlap(left: &StoragePath, right: &StoragePath) -> bool {
    let left: Vec<_> = left.segments().collect();
    let right: Vec<_> = right.segments().collect();
    let common = left.len().min(right.len());
    let (Some(left_prefix), Some(right_prefix)) = (left.get(..common), right.get(..common)) else {
        return false;
    };
    left_prefix == right_prefix
}

fn aliases_leaf_path(path: &StoragePath, leaf_directory: &StoragePath) -> bool {
    let path_segments: Vec<_> = path.segments().collect();
    let directory_segments: Vec<_> = leaf_directory.segments().collect();
    if path_segments.len() <= directory_segments.len() {
        return false;
    }
    let Some(prefix) = path_segments.get(..directory_segments.len()) else {
        return false;
    };
    if prefix != directory_segments {
        return false;
    }
    let Some(slot) = path_segments.get(directory_segments.len()) else {
        return false;
    };
    slot.len() == 16
        && slot
            .iter()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
}

pub(super) fn valid_frontier(tree_size: u64, frontier: &[Vec<u8>], root: &[u8]) -> bool {
    if frontier.len() != tree_size.count_ones() as usize
        || frontier.iter().any(|hash| hash.len() != 32)
    {
        return false;
    }
    let mut iter = frontier.iter().rev();
    let Some(mut acc) = iter.next().cloned() else {
        return root == sha256(&[]);
    };
    for left in iter {
        let capacity = left.len().saturating_add(acc.len()).saturating_add(1);
        let mut preimage = Vec::with_capacity(capacity);
        preimage.push(NODE_PREFIX);
        preimage.extend_from_slice(left);
        preimage.extend_from_slice(&acc);
        acc = sha256(&preimage);
    }
    acc == root
}

/// Why pair validation or publication failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicationPairError {
    /// Configuration is internally inconsistent.
    InvalidConfig(&'static str),
    /// Caller input is internally inconsistent before storage is touched.
    InvalidInput(&'static str),
    /// Checkpoint/v2 decoding or cross-field validation failed.
    Checkpoint(WireError),
    /// Mutable state bytes are malformed.
    StateCodec(RecordError),
    /// Advertised-head bytes are malformed.
    HeadCodec(RecordError),
    /// Stored state violates a semantic invariant.
    InvalidState(&'static str),
    /// The injected native hasher is unavailable.
    HashUnavailable(&'static str),
    /// The injected native hasher returned a wrong-width digest.
    HashWidth {
        /// Stable field being hashed.
        field: &'static str,
        /// Required width.
        expected: usize,
        /// Supplied width.
        actual: usize,
    },
    /// A checkpoint does not bind the caller-authenticated cut.
    CutMismatch(&'static str),
    /// The dependent leaf does not bind the exact immediately preceding anchor.
    AnchorMismatch(&'static str),
    /// A size, root, serial, watermark or schedule moved backward or repeated.
    MonotonicityViolation(&'static str),
    /// An idle publication was not presented at its fixed logical tick.
    TickNotDue {
        /// Scheduled logical tick.
        expected_ms: u64,
        /// Caller-supplied logical time.
        actual_ms: u64,
    },
    /// A persisted half-pair may only be completed by the identical input.
    ConflictingReservation,
    /// An immutable leaf position is occupied by different bytes.
    ForkHaltOccupiedLeaf {
        /// Conflicting publication position.
        position: u64,
    },
    /// The advertised head is a conflicting same-size or future head.
    ForkHaltConflictingHead,
    /// Compare-and-publish precondition was lost.
    PublicationConflict(StorageFailure),
    /// Storage failed for a non-conflict reason.
    Storage(StorageFailure),
}

impl PublicationPairError {
    /// Stable machine-readable refusal code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidConfig(_) => "ERR_PUBLICATION_CONFIG",
            Self::InvalidInput(_) => "ERR_PUBLICATION_INPUT",
            Self::Checkpoint(error) => error.kind.code(),
            Self::StateCodec(error) | Self::HeadCodec(error) => error.kind.code(),
            Self::InvalidState(_) => "ERR_PUBLICATION_STATE",
            Self::HashUnavailable(_) => "ERR_PUBLICATION_HASH_UNAVAILABLE",
            Self::HashWidth { .. } => "ERR_PUBLICATION_HASH_WIDTH",
            Self::CutMismatch(_) => "ERR_PUBLICATION_CUT_MISMATCH",
            Self::AnchorMismatch(_) => "ERR_PUBLICATION_ANCHOR_MISMATCH",
            Self::MonotonicityViolation(_) => "ERR_PUBLICATION_MONOTONICITY",
            Self::TickNotDue { .. } => "ERR_PUBLICATION_TICK_NOT_DUE",
            Self::ConflictingReservation => "ERR_PUBLICATION_CONFLICTING_RESERVATION",
            Self::ForkHaltOccupiedLeaf { .. } => "ERR_PUBLICATION_FORK_HALT_LEAF",
            Self::ForkHaltConflictingHead => "ERR_PUBLICATION_FORK_HALT_HEAD",
            Self::PublicationConflict(error) | Self::Storage(error) => error.code(),
        }
    }
}

impl fmt::Display for PublicationPairError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.code())
    }
}
impl Error for PublicationPairError {}
