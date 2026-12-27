//! Adjacent native-anchor/dependent publication pairs (M4 task 4.1).
//!
//! One private authority domain publishes one isolated checkpoint leaf chain.
//! Every fresh dependent leaf is preceded by its identity anchor at the
//! immediately preceding position. The exact pair reservation is compare-and-
//! published before either leaf append; after a restart only the byte- and
//! hash-identical pair may be finished. Leaf objects are immutable exact-position
//! objects. Every interior RFC 9162 node formed while appending is also written
//! as an immutable exact-range object, giving proof serving a bounded authenticated
//! source for already-published prefixes. The advertised head is published only
//! after both leaves, those subtree objects and the ready-to-advertise reservation
//! are durable. An exact completed retry is a
//! duplicate, never a fresh head.
//!
//! This module validates checkpoint/v2 shape, pins, cut equality and native
//! monotonicity. Signatures, witness quorum validation, authentication of the
//! private serving endpoint, and the network adapter that exports these objects
//! belong to their owning tasks. Hashing is injected; the module performs no I/O
//! beyond the typed storage boundary and reads no wall clock.

use aws_lc_rs::digest;

use std::error::Error;
use std::fmt;

use pqvcs_server_error::error::StorageFailure;
use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::rec_codec::{
    put_b, put_id, put_n, put_u64, HashAlg, Reader, RecordError, TypedId,
};
use pqvcs_server_foundation::storage::{PublishMode, PublishReceipt, StorageFs, StoragePath};
use pqvcs_server_foundation::wire::WireError;
use pqvcs_server_identity::checkpoint_v2::{self, CheckpointPin, CheckpointV2};
use pqvcs_server_ops_core::envelope_v2::NativeHash;
use pqvcs_server_proofs_core::proof_preimage::NativeHasher;
use pqvcs_server_proofs_custody::floor_custody::FloorStorageFs;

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

const STATE_TAG: &[u8] = b"pqvcs/publication-pair-state/v1\0";
const HEAD_TAG: &[u8] = b"pqvcs/publication-head/v1\0";
const LEAF_PREFIX: u8 = 0x00;
const NODE_PREFIX: u8 = 0x01;

fn sha256(bytes: &[u8]) -> Vec<u8> {
    digest::digest(&digest::SHA256, bytes).as_ref().to_vec()
}

fn alg(native: NativeHash) -> HashAlg {
    match native {
        NativeHash::Sha384 => HashAlg::Sha384,
        NativeHash::Sha512 => HashAlg::Sha512,
    }
}

fn native(native_hash: &[u8]) -> Option<NativeHash> {
    match native_hash {
        b"sha384" => Some(NativeHash::Sha384),
        b"sha512" => Some(NativeHash::Sha512),
        _ => None,
    }
}

fn typed(native: NativeHash, digest: Vec<u8>) -> TypedId {
    TypedId {
        alg: alg(native),
        digest,
    }
}

fn typed_from_checkpoint(native: NativeHash, value: &(Vec<u8>, Vec<u8>)) -> Option<TypedId> {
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

fn valid_frontier(tree_size: u64, frontier: &[Vec<u8>], root: &[u8]) -> bool {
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

#[derive(Debug, Clone, PartialEq, Eq)]
struct Progress {
    size: u64,
    root: TypedId,
    cut_size: u64,
    cut_root: TypedId,
    serial: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PairRef {
    anchor_position: u64,
    anchor_id: TypedId,
    dependent_position: u64,
    dependent_id: TypedId,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    Appending,
    ReadyToAdvertise,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Reservation {
    stage: Stage,
    pair: PairRef,
    ready_head: Vec<u8>,
    next_idle_tick_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct State {
    next_idle_tick_ms: u64,
    coverage_ms: u64,
    tree_size: u64,
    tree_root: Vec<u8>,
    frontier: Vec<Vec<u8>>,
    completed_head: Option<Vec<u8>>,
    anchor_progress: Option<Progress>,
    dependent_progress: Option<Progress>,
    last_pair: Option<PairRef>,
    reservation: Option<Reservation>,
}

fn put_opt_progress(out: &mut Vec<u8>, value: Option<&Progress>) -> Result<(), RecordError> {
    put_u64(out, u64::from(value.is_some()));
    if let Some(progress) = value {
        put_u64(out, progress.size);
        put_id(out, &progress.root)?;
        put_u64(out, progress.cut_size);
        put_id(out, &progress.cut_root)?;
        put_u64(out, progress.serial);
    }
    Ok(())
}

fn opt_progress(r: &mut Reader<'_>, native: NativeHash) -> Result<Option<Progress>, RecordError> {
    let present = r.u64_in(&[0, 1])? == 1;
    if !present {
        return Ok(None);
    }
    let size = r.u64()?;
    let root = r.id()?;
    let cut_size = r.u64()?;
    let cut_root = r.id()?;
    let serial = r.u64()?;
    if root.alg != alg(native) || cut_root.alg != alg(native) {
        return Err(r.error_here(pqvcs_server_foundation::rec_codec::RecordErrorKind::InvalidValue));
    }
    Ok(Some(Progress {
        size,
        root,
        cut_size,
        cut_root,
        serial,
    }))
}

fn put_pair(out: &mut Vec<u8>, pair: &PairRef) -> Result<(), RecordError> {
    put_u64(out, pair.anchor_position);
    put_id(out, &pair.anchor_id)?;
    put_u64(out, pair.dependent_position);
    put_id(out, &pair.dependent_id)
}

fn pair_reader(r: &mut Reader<'_>, native: NativeHash) -> Result<PairRef, RecordError> {
    let anchor_position = r.u64()?;
    let anchor_id = r.id()?;
    let dependent_position = r.u64()?;
    let dependent_id = r.id()?;
    if anchor_id.alg != alg(native) || dependent_id.alg != alg(native) {
        return Err(r.error_here(pqvcs_server_foundation::rec_codec::RecordErrorKind::InvalidValue));
    }
    Ok(PairRef {
        anchor_position,
        anchor_id,
        dependent_position,
        dependent_id,
    })
}

impl State {
    fn encode(&self, pins: &PublicationPins) -> Result<Vec<u8>, RecordError> {
        let mut out = Vec::new();
        out.extend_from_slice(STATE_TAG);
        put_u64(&mut out, 2);
        put_b(&mut out, &pins.origin)?;
        put_b(&mut out, &pins.identity.domain)?;
        put_b(&mut out, &pins.identity.log)?;
        put_b(&mut out, &pins.dependent.log)?;
        put_b(&mut out, alg(pins.native).name())?;
        put_u64(&mut out, self.tree_size);
        put_u64(&mut out, self.next_idle_tick_ms);
        put_u64(&mut out, self.coverage_ms);
        put_b(&mut out, &self.tree_root)?;
        put_n(&mut out, self.frontier.len())?;
        for hash in &self.frontier {
            put_b(&mut out, hash)?;
        }
        put_u64(&mut out, u64::from(self.completed_head.is_some()));
        if let Some(completed_head) = &self.completed_head {
            put_b(&mut out, completed_head)?;
        }
        put_opt_progress(&mut out, self.anchor_progress.as_ref())?;
        put_opt_progress(&mut out, self.dependent_progress.as_ref())?;
        put_u64(&mut out, u64::from(self.last_pair.is_some()));
        if let Some(pair) = &self.last_pair {
            put_pair(&mut out, pair)?;
        }
        put_u64(&mut out, u64::from(self.reservation.is_some()));
        if let Some(reservation) = &self.reservation {
            put_u64(
                &mut out,
                match reservation.stage {
                    Stage::Appending => 1,
                    Stage::ReadyToAdvertise => 2,
                },
            );
            put_pair(&mut out, &reservation.pair)?;
            put_b(&mut out, &reservation.ready_head)?;
            put_u64(&mut out, u64::from(reservation.next_idle_tick_ms.is_some()));
            if let Some(next_idle_tick_ms) = reservation.next_idle_tick_ms {
                put_u64(&mut out, next_idle_tick_ms);
            }
        }
        Ok(out)
    }

    fn decode(bytes: &[u8], pins: &PublicationPins) -> Result<Self, PublicationPairError> {
        if bytes.len() > MAX_PUBLICATION_STATE_BYTES {
            return Err(PublicationPairError::InvalidState("bytes"));
        }
        let mut r = Reader::new(bytes);
        let decode =
            |result: Result<Self, RecordError>| result.map_err(PublicationPairError::StateCodec);
        decode((|| {
            r.tag(STATE_TAG)?;
            if r.u64_in(&[2])? != 2 {
                return Err(r.error_here(
                    pqvcs_server_foundation::rec_codec::RecordErrorKind::InvalidValue,
                ));
            }
            if r.b()?.bytes != pins.origin
                || r.d()? != pins.identity.domain
                || r.d()? != pins.identity.log
                || r.d()? != pins.dependent.log
                || r.b()?.bytes != alg(pins.native).name()
            {
                return Err(r.error_here(
                    pqvcs_server_foundation::rec_codec::RecordErrorKind::ScopeMismatch,
                ));
            }
            let tree_size = r.u64()?;
            let next_idle_tick_ms = r.u64()?;
            let coverage_ms = r.u64()?;
            let tree_root = r.b()?.bytes.to_vec();
            if tree_root.len() != 32 {
                return Err(r.error_here(
                    pqvcs_server_foundation::rec_codec::RecordErrorKind::InvalidValue,
                ));
            }
            let width = 32usize;
            let count = r.count(5)?;
            if count > MAX_FRONTIER_HASHES {
                return Err(
                    r.error_here(pqvcs_server_foundation::rec_codec::RecordErrorKind::Malformed)
                );
            }
            let mut frontier = Vec::with_capacity(count);
            for _ in 0..count {
                let hash = r.b()?.bytes.to_vec();
                if hash.len() != width {
                    return Err(r.error_here(
                        pqvcs_server_foundation::rec_codec::RecordErrorKind::InvalidValue,
                    ));
                }
                frontier.push(hash);
            }
            let completed_head = if r.u64_in(&[0, 1])? == 1 {
                let bytes = r.b()?.bytes.to_vec();
                if bytes.len() > MAX_PUBLICATION_HEAD_BYTES {
                    return Err(r.error_here(
                        pqvcs_server_foundation::rec_codec::RecordErrorKind::Malformed,
                    ));
                }
                Some(bytes)
            } else {
                None
            };
            let anchor_progress = opt_progress(&mut r, pins.native)?;
            let dependent_progress = opt_progress(&mut r, pins.native)?;
            let last_pair = if r.u64_in(&[0, 1])? == 1 {
                Some(pair_reader(&mut r, pins.native)?)
            } else {
                None
            };
            let reservation = if r.u64_in(&[0, 1])? == 1 {
                let stage = match r.u64_in(&[1, 2])? {
                    1 => Stage::Appending,
                    _ => Stage::ReadyToAdvertise,
                };
                let pair = pair_reader(&mut r, pins.native)?;
                let ready_head = r.b()?.bytes.to_vec();
                let next_idle_tick_ms = if r.u64_in(&[0, 1])? == 1 {
                    Some(r.u64()?)
                } else {
                    None
                };
                if ready_head.len() > MAX_PUBLICATION_HEAD_BYTES
                    || (stage == Stage::Appending) != ready_head.is_empty()
                {
                    return Err(r.error_here(
                        pqvcs_server_foundation::rec_codec::RecordErrorKind::InvalidValue,
                    ));
                }
                Some(Reservation {
                    stage,
                    pair,
                    ready_head,
                    next_idle_tick_ms,
                })
            } else {
                None
            };
            r.finish()?;
            Ok(Self {
                next_idle_tick_ms,
                coverage_ms,
                tree_size,
                tree_root,
                frontier,
                completed_head,
                anchor_progress,
                dependent_progress,
                last_pair,
                reservation,
            })
        })())
    }

    fn validate_invariants(&self) -> Result<(), PublicationPairError> {
        if let Some(reservation) = &self.reservation
            && (reservation.pair.anchor_position != self.tree_size
                || reservation.pair.dependent_position != self.tree_size.saturating_add(1)
                || reservation.pair.dependent_position
                    != reservation.pair.anchor_position.saturating_add(1))
        {
            return Err(PublicationPairError::InvalidState("reservation.position"));
        }
        if !self.tree_size.is_multiple_of(2) {
            return Err(PublicationPairError::InvalidState("treeSize.pair"));
        }
        if self.tree_size == 0 {
            if self.completed_head.is_some() || self.last_pair.is_some() {
                return Err(PublicationPairError::InvalidState("completed.genesis"));
            }
        } else {
            let dependent_position = self
                .tree_size
                .checked_sub(1)
                .ok_or(PublicationPairError::InvalidState("treeSize.pair"))?;
            let anchor_position = self
                .tree_size
                .checked_sub(2)
                .ok_or(PublicationPairError::InvalidState("treeSize.pair"))?;
            let Some(pair) = &self.last_pair else {
                return Err(PublicationPairError::InvalidState("lastPair.missing"));
            };
            if pair.anchor_position != anchor_position
                || pair.dependent_position != dependent_position
                || self.completed_head.is_none()
            {
                return Err(PublicationPairError::InvalidState("completed.position"));
            }
        }
        if u64::try_from(self.frontier.len()).unwrap_or(u64::MAX) > 64 {
            return Err(PublicationPairError::InvalidState("frontier"));
        }
        if !valid_frontier(self.tree_size, &self.frontier, &self.tree_root) {
            return Err(PublicationPairError::InvalidState("frontier.root"));
        }
        Ok(())
    }
}

/// Decoded advertised publication head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicationHead {
    /// Publication tree size after the pair.
    pub tree_size: u64,
    /// RFC 9162 SHA-256 root over checkpoint leaves.
    pub tree_root: Vec<u8>,
    /// Compact power-of-two frontier, descending subtree size.
    pub frontier: Vec<Vec<u8>>,
    /// Anchor position.
    pub anchor_position: u64,
    /// Native payload ID at the anchor position.
    pub anchor_payload_id: TypedId,
    /// Dependent position.
    pub dependent_position: u64,
    /// Native payload ID at the dependent position.
    pub dependent_payload_id: TypedId,
    /// Identity size bound by the anchor.
    pub identity_size: u64,
    /// Identity root bound by the anchor.
    pub identity_root: TypedId,
    /// Journal cut size.
    pub cut_size: u64,
    /// Journal cut root.
    pub cut_root: TypedId,
    /// Anchor heartbeat serial.
    pub heartbeat_serial: u64,
    /// Pair checkpoint logical time.
    pub checkpoint_ms: u64,
    /// Durable sampled HWM watermark.
    pub covered_through_ms: u64,
}

impl PublicationHead {
    /// Encodes this head under its pinned authority scope.
    pub fn encode(&self, pins: &PublicationPins) -> Result<Vec<u8>, RecordError> {
        let mut out = Vec::new();
        out.extend_from_slice(HEAD_TAG);
        put_u64(&mut out, 1);
        put_b(&mut out, &pins.origin)?;
        put_b(&mut out, &pins.identity.domain)?;
        put_b(&mut out, alg(pins.native).name())?;
        put_u64(&mut out, self.tree_size);
        put_b(&mut out, &self.tree_root)?;
        put_n(&mut out, self.frontier.len())?;
        for hash in &self.frontier {
            put_b(&mut out, hash)?;
        }
        put_u64(&mut out, self.anchor_position);
        put_id(&mut out, &self.anchor_payload_id)?;
        put_u64(&mut out, self.dependent_position);
        put_id(&mut out, &self.dependent_payload_id)?;
        put_u64(&mut out, self.identity_size);
        put_id(&mut out, &self.identity_root)?;
        put_u64(&mut out, self.cut_size);
        put_id(&mut out, &self.cut_root)?;
        put_u64(&mut out, self.heartbeat_serial);
        put_u64(&mut out, self.checkpoint_ms);
        put_u64(&mut out, self.covered_through_ms);
        Ok(out)
    }

    /// Decodes and semantically validates an advertised head for `pins`.
    pub fn decode(bytes: &[u8], pins: &PublicationPins) -> Result<Self, PublicationPairError> {
        if bytes.len() > MAX_PUBLICATION_HEAD_BYTES {
            return Err(PublicationPairError::HeadCodec(RecordError::new(
                pqvcs_server_foundation::rec_codec::RecordErrorKind::Malformed,
                0,
            )));
        }
        let mut r = Reader::new(bytes);
        (|| {
            r.tag(HEAD_TAG)?;
            let _version = r.u64_in(&[1])?;
            if r.b()?.bytes != pins.origin
                || r.d()? != pins.identity.domain
                || r.b()?.bytes != alg(pins.native).name()
            {
                return Err(r.error_here(
                    pqvcs_server_foundation::rec_codec::RecordErrorKind::ScopeMismatch,
                ));
            }
            let tree_size = r.u64()?;
            let tree_root = r.b()?.bytes.to_vec();
            let width = 32usize;
            if tree_root.len() != width {
                return Err(r.error_here(
                    pqvcs_server_foundation::rec_codec::RecordErrorKind::InvalidValue,
                ));
            }
            let count = r.count(5)?;
            if count > MAX_FRONTIER_HASHES {
                return Err(
                    r.error_here(pqvcs_server_foundation::rec_codec::RecordErrorKind::Malformed)
                );
            }
            let mut frontier = Vec::with_capacity(count);
            for _ in 0..count {
                let hash = r.b()?.bytes.to_vec();
                if hash.len() != width {
                    return Err(r.error_here(
                        pqvcs_server_foundation::rec_codec::RecordErrorKind::InvalidValue,
                    ));
                }
                frontier.push(hash);
            }
            let anchor_position = r.u64()?;
            let anchor_payload_id = r.id()?;
            let dependent_position = r.u64()?;
            let dependent_payload_id = r.id()?;
            let identity_size = r.u64()?;
            let identity_root = r.id()?;
            let cut_size = r.u64()?;
            let cut_root = r.id()?;
            let heartbeat_serial = r.u64()?;
            let checkpoint_ms = r.u64()?;
            let covered_through_ms = r.u64()?;
            r.finish()?;
            if anchor_payload_id.alg != alg(pins.native)
                || dependent_payload_id.alg != alg(pins.native)
                || identity_root.alg != alg(pins.native)
                || cut_root.alg != alg(pins.native)
                || dependent_position != anchor_position.saturating_add(1)
                || tree_size != dependent_position.saturating_add(1)
                || !valid_frontier(tree_size, &frontier, &tree_root)
            {
                return Err(r.error_here(
                    pqvcs_server_foundation::rec_codec::RecordErrorKind::InvalidValue,
                ));
            }
            Ok(Self {
                tree_size,
                tree_root,
                frontier,
                anchor_position,
                anchor_payload_id,
                dependent_position,
                dependent_payload_id,
                identity_size,
                identity_root,
                cut_size,
                cut_root,
                heartbeat_serial,
                checkpoint_ms,
                covered_through_ms,
            })
        })()
        .map_err(PublicationPairError::HeadCodec)
    }
}

/// Successful publication report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicationReport {
    /// New advertised head.
    pub head: PublicationHead,
    /// Whether this call completed a persisted half-pair rather than creating a new reservation.
    pub resumed: bool,
    /// Head publication receipt; absent when exact head bytes were already advertised.
    pub head_receipt: Option<PublishReceipt>,
}

/// Pair publication outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicationOutcome {
    /// A complete pair advanced the advertised publication head.
    Published(Box<PublicationReport>),
    /// The exact pair was already complete; no fresh serial, position or head was made.
    Duplicate,
}

/// Durable clock pins derived only from a complete adjacent publication pair.
///
/// These are the sole publisher facts a witness/intake reconciliation loop may
/// use to refresh coverage, heartbeat or intake clocks. A persisted reservation,
/// a lone anchor leaf, a missing dependent leaf and re-serving an old head all
/// leave every field at the last completed pair's value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicationClockPins {
    /// Tree size after the last complete pair; zero before the first pair.
    pub complete_tree_size: u64,
    /// RFC 9162 root after the last complete pair.
    pub complete_tree_root: Vec<u8>,
    /// Durable sampled HWM watermark committed by the last complete pair.
    pub covered_through_ms: u64,
    /// Checkpoint time of the last complete pair, when one exists.
    pub checkpoint_ms: Option<u64>,
    /// Heartbeat serial of the last complete pair, when one exists.
    pub heartbeat_serial: Option<u64>,
    /// Next fixed idle tick. A reserved idle pair does not advance this clock
    /// until the pair is complete and the final state is durable.
    pub next_idle_tick_ms: u64,
}

/// Recovery state of one immutable leaf occupied by a reservation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PublicationLeafRecovery {
    /// No bytes survive at the reserved exact position.
    Missing,
    /// Bytes at the reserved exact position hash to the reserved payload ID.
    Exact,
    /// Different bytes occupy the reserved exact position.
    Conflict,
}

/// Recovery state of the mutable advertised head object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PublicationHeadRecovery {
    /// No advertised head exists and none is required yet.
    Missing,
    /// The advertised head is exactly the last completed head.
    Prior,
    /// The advertised head is exactly the persisted ready-to-advertise head of
    /// the incomplete reservation.
    Ready,
    /// The advertised head is required but absent, or well-formed bytes conflict
    /// with both the completed head and the ready reservation head.
    Conflict,
    /// The advertised head bytes are malformed for this pinned publication tree.
    Malformed,
}

/// Durable stage of a reserved pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PublicationReservationStage {
    /// Leaf and subtree objects are still being completed before head advertisement.
    Appending,
    /// The exact head has been persisted in the reservation and may be advertised.
    ReadyToAdvertise,
}

/// Inspection of one reserved adjacent pair after a write/crash interruption.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicationReservedRecovery {
    /// Persisted recovery stage.
    pub stage: PublicationReservationStage,
    /// Reserved anchor position.
    pub anchor_position: u64,
    /// Reserved dependent position.
    pub dependent_position: u64,
    /// State of the anchor leaf at `anchor_position`.
    pub anchor_leaf: PublicationLeafRecovery,
    /// State of the dependent leaf at `dependent_position`.
    pub dependent_leaf: PublicationLeafRecovery,
}

/// Overall publication recovery classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PublicationRecoveryStatus {
    /// No incomplete pair reservation is durable.
    Complete,
    /// A reserved position may be retried only with its exact reserved payload.
    ResumeReserved,
    /// Conflicting or malformed publication evidence requires a halt.
    ForkHalt,
}

/// Non-mutating publication recovery inspection.
///
/// This report deliberately separates recovery classification from clock pins:
/// callers can repair or halt the reserved lane without ever treating a partial
/// pair as a qualifying coverage or intake-clock event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicationRecoveryReport {
    /// Overall recovery classification.
    pub status: PublicationRecoveryStatus,
    /// Clocks pinned by the last complete pair only.
    pub clocks: PublicationClockPins,
    /// Reserved-pair inspection, when a reservation is durable.
    pub reservation: Option<PublicationReservedRecovery>,
    /// Advertised-head inspection.
    pub head: PublicationHeadRecovery,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SubtreeNode {
    start: u64,
    width: u64,
    hash: Vec<u8>,
}

#[derive(Debug, Clone)]
struct ValidatedPair {
    anchor: CheckpointV2,
    dependent: CheckpointV2,
    anchor_payload: Vec<u8>,
    dependent_payload: Vec<u8>,
    pair: PairRef,
    checkpoint_ms: u64,
    covered_through_ms: u64,
}

/// Publisher for one isolated private authority-domain publication tree.
#[derive(Debug)]
pub struct PublicationPairPublisher<S> {
    storage: S,
    paths: PublicationPaths,
    pins: PublicationPins,
    cadence: PublicationCadence,
    schedule_origin_ms: u64,
}

impl<S: FloorStorageFs> PublicationPairPublisher<S> {
    /// Constructs the publisher. `schedule_origin_ms` anchors the first fixed
    /// idle schedule only when no durable state exists.
    pub fn new(
        storage: S,
        paths: PublicationPaths,
        pins: PublicationPins,
        cadence: PublicationCadence,
        schedule_origin_ms: u64,
    ) -> Result<Self, PublicationPairError> {
        pins.check()?;
        Ok(Self {
            storage,
            paths,
            pins,
            cadence,
            schedule_origin_ms,
        })
    }

    /// Borrows storage for adapter or test inspection.
    pub const fn storage(&self) -> &S {
        &self.storage
    }

    /// Mutably borrows storage for adapter or test fault control.
    pub fn storage_mut(&mut self) -> &mut S {
        &mut self.storage
    }

    /// Consumes the publisher and returns its storage.
    pub fn into_storage(self) -> S {
        self.storage
    }

    /// Inspects durable publication recovery state without mutating storage.
    ///
    /// The returned clock projection is intentionally narrower than the durable
    /// state: `reservation.next_idle_tick_ms` and the checkpoint watermark in a
    /// half-written pair are never copied into it. Only completion of the whole
    /// adjacent pair produces a qualifying clock event. Conflicting bytes at a
    /// reserved position or in the advertised head classify the lane as
    /// [`PublicationRecoveryStatus::ForkHalt`]; callers must repair externally
    /// rather than overwrite the evidence.
    pub fn inspect_recovery(
        &mut self,
        hasher: &dyn NativeHasher,
    ) -> Result<PublicationRecoveryReport, PublicationPairError> {
        let state = match self.read_state()? {
            Some(state) => state,
            None => self.initial_state()?,
        };
        state.validate_invariants()?;
        let clocks = self.clock_pins(&state)?;
        let head = self.inspect_head_recovery(&state)?;
        let head_fault = matches!(
            head,
            PublicationHeadRecovery::Conflict | PublicationHeadRecovery::Malformed
        );
        let mut leaf_fault = false;
        let mut reservation_report = None;
        if let Some(reservation) = &state.reservation {
            let anchor_leaf = self.inspect_reserved_leaf(
                reservation.pair.anchor_position,
                &reservation.pair.anchor_id,
                hasher,
            )?;
            let dependent_leaf = self.inspect_reserved_leaf(
                reservation.pair.dependent_position,
                &reservation.pair.dependent_id,
                hasher,
            )?;
            leaf_fault = matches!(anchor_leaf, PublicationLeafRecovery::Conflict)
                || matches!(dependent_leaf, PublicationLeafRecovery::Conflict);
            reservation_report = Some(PublicationReservedRecovery {
                stage: match reservation.stage {
                    Stage::Appending => PublicationReservationStage::Appending,
                    Stage::ReadyToAdvertise => PublicationReservationStage::ReadyToAdvertise,
                },
                anchor_position: reservation.pair.anchor_position,
                dependent_position: reservation.pair.dependent_position,
                anchor_leaf,
                dependent_leaf,
            });
        }
        let status = if head_fault || leaf_fault {
            PublicationRecoveryStatus::ForkHalt
        } else if reservation_report.is_some() {
            PublicationRecoveryStatus::ResumeReserved
        } else {
            PublicationRecoveryStatus::Complete
        };
        Ok(PublicationRecoveryReport {
            status,
            clocks,
            reservation: reservation_report,
            head,
        })
    }

    /// Publishes or exactly resumes one adjacent anchor/dependent pair.
    ///
    /// The fixed idle schedule is enforced only for [`PublicationCause::IdleTick`].
    /// Activity does not refresh the schedule and duplicate completed input never
    /// refreshes any clock or head.
    pub fn publish_pair(
        &mut self,
        now_ms: u64,
        cause: PublicationCause,
        input: PublicationPairInput<'_>,
        hasher: &dyn NativeHasher,
    ) -> Result<PublicationOutcome, PublicationPairError> {
        let state_path = self.paths.state().clone();
        let mut state_metadata = match self.storage.object_metadata(&state_path) {
            Ok((generation, fence)) => Some((generation, fence)),
            Err(StorageFailure::NotFound) => None,
            Err(error) => return Err(PublicationPairError::Storage(error)),
        };
        let mut state = match self.read_state()? {
            Some(state) => state,
            None => self.initial_state()?,
        };
        state.validate_invariants()?;
        let validated = self.validate_input(&state, now_ms, cause, input, hasher)?;
        if state.last_pair.as_ref() == Some(&validated.pair) && state.reservation.is_none() {
            return Ok(PublicationOutcome::Duplicate);
        }

        let resumed = state.reservation.is_some();
        if let Some(reservation) = &state.reservation {
            if reservation.pair != validated.pair {
                return Err(PublicationPairError::ConflictingReservation);
            }
        } else {
            self.preflight_completed_head(&state)?;
            self.preflight_leaf(validated.pair.anchor_position, input.anchor_payload)?;
            self.preflight_leaf(validated.pair.dependent_position, input.dependent_payload)?;
            let next_idle_tick_ms = if cause == PublicationCause::IdleTick {
                Some(
                    now_ms
                        .checked_add(self.cadence.tick_interval_ms())
                        .ok_or(PublicationPairError::InvalidInput("schedule.overflow"))?,
                )
            } else {
                None
            };
            let reservation = Reservation {
                stage: Stage::Appending,
                pair: validated.pair.clone(),
                ready_head: Vec::new(),
                next_idle_tick_ms,
            };
            state.reservation = Some(reservation);
            let receipt = self.write_state(&state, state_metadata)?;
            state_metadata = Some((receipt.generation, receipt.fence));
        }

        if resumed {
            let state_directory = self.paths.state().parent();
            self.storage
                .sync_dir(&state_directory)
                .map_err(PublicationPairError::Storage)?;
        }
        self.ensure_leaf(validated.pair.anchor_position, input.anchor_payload)?;
        self.ensure_leaf(validated.pair.dependent_position, input.dependent_payload)?;
        for node in self.pair_subtree_nodes(&state, &validated)? {
            self.ensure_subtree(&node)?;
        }

        let ready_head = match state
            .reservation
            .as_ref()
            .map(|r| (r.stage, r.ready_head.clone()))
        {
            Some((Stage::ReadyToAdvertise, bytes)) => {
                let recomputed = self.build_head(&state, &validated)?;
                let recomputed_bytes = recomputed
                    .encode(&self.pins)
                    .map_err(PublicationPairError::HeadCodec)?;
                if bytes != recomputed_bytes {
                    return Err(PublicationPairError::InvalidState("readyHead"));
                }
                bytes
            }
            Some((Stage::Appending, _)) => {
                let head = self.build_head(&state, &validated)?;
                let bytes = head
                    .encode(&self.pins)
                    .map_err(PublicationPairError::HeadCodec)?;
                if let Some(reservation) = &mut state.reservation {
                    reservation.stage = Stage::ReadyToAdvertise;
                    reservation.ready_head = bytes.clone();
                }
                let receipt = self.write_state(&state, state_metadata)?;
                state_metadata = Some((receipt.generation, receipt.fence));
                bytes
            }
            None => return Err(PublicationPairError::InvalidState("reservation.missing")),
        };

        let head = PublicationHead::decode(&ready_head, &self.pins)?;
        let head_receipt = self.ensure_advertised_head(&state, &ready_head, &head)?;
        self.complete_state(&mut state, &validated, &head)?;
        self.write_state(&state, state_metadata)?;
        Ok(PublicationOutcome::Published(Box::new(PublicationReport {
            head,
            resumed,
            head_receipt,
        })))
    }

    fn initial_state(&self) -> Result<State, PublicationPairError> {
        let empty_root = sha256(&[]);
        let first_tick = self
            .schedule_origin_ms
            .checked_add(self.cadence.tick_interval_ms())
            .ok_or(PublicationPairError::InvalidConfig("schedule.overflow"))?;
        Ok(State {
            next_idle_tick_ms: first_tick,
            coverage_ms: 0,
            tree_size: 0,
            tree_root: empty_root,
            frontier: Vec::new(),
            completed_head: None,
            anchor_progress: None,
            dependent_progress: None,
            last_pair: None,
            reservation: None,
        })
    }

    fn hash(
        &self,
        hasher: &dyn NativeHasher,
        bytes: &[u8],
        field: &'static str,
    ) -> Result<Vec<u8>, PublicationPairError> {
        let algorithm = alg(self.pins.native);
        let Some(digest) = hasher.hash(algorithm, bytes) else {
            return Err(PublicationPairError::HashUnavailable(field));
        };
        if digest.len() == algorithm.width() {
            Ok(digest)
        } else {
            Err(PublicationPairError::HashWidth {
                field,
                expected: algorithm.width(),
                actual: digest.len(),
            })
        }
    }

    fn decode_and_hash(
        &self,
        payload: &'static str,
        bytes: &[u8],
        pin: &CheckpointPin,
        hasher: &dyn NativeHasher,
    ) -> Result<(CheckpointV2, TypedId), PublicationPairError> {
        if bytes.is_empty() || bytes.len() > MAX_PUBLICATION_LEAF_BYTES {
            return Err(PublicationPairError::InvalidInput("leaf.bytes"));
        }
        let checkpoint = checkpoint_v2::decode(bytes, &self.pins.profiles, pin)
            .map_err(PublicationPairError::Checkpoint)?;
        if native(&checkpoint.native_hash) != Some(self.pins.native) {
            return Err(PublicationPairError::InvalidInput("nativeHash"));
        }
        if checkpoint.origin != self.pins.origin {
            return Err(PublicationPairError::InvalidInput("origin"));
        }
        let digest = self.hash(hasher, bytes, payload)?;
        Ok((checkpoint, typed(self.pins.native, digest)))
    }

    #[allow(clippy::arithmetic_side_effects)]
    fn validate_input(
        &self,
        state: &State,
        now_ms: u64,
        cause: PublicationCause,
        input: PublicationPairInput<'_>,
        hasher: &dyn NativeHasher,
    ) -> Result<ValidatedPair, PublicationPairError> {
        let (anchor, anchor_id) = self.decode_and_hash(
            "anchorPayload",
            input.anchor_payload,
            &self.pins.identity,
            hasher,
        )?;
        let (dependent, dependent_id) = self.decode_and_hash(
            "dependentPayload",
            input.dependent_payload,
            &self.pins.dependent,
            hasher,
        )?;
        let pair = PairRef {
            anchor_position: anchor.publication_position,
            anchor_id,
            dependent_position: dependent.publication_position,
            dependent_id,
        };
        if state.last_pair.as_ref() == Some(&pair) && state.reservation.is_none() {
            let checkpoint_ms = anchor.checkpoint_ms;
            let covered_through_ms = anchor.covered_through_ms;
            return Ok(ValidatedPair {
                anchor,
                dependent,
                anchor_payload: input.anchor_payload.to_vec(),
                dependent_payload: input.dependent_payload.to_vec(),
                pair,
                checkpoint_ms,
                covered_through_ms,
            });
        }
        if dependent.anchor_index != anchor.publication_position
            || dependent.publication_position != anchor.publication_position.saturating_add(1)
            || anchor.publication_position != state.tree_size
            || dependent.publication_position != state.tree_size.saturating_add(1)
        {
            return Err(PublicationPairError::AnchorMismatch("position"));
        }
        if dependent.anchor_payload_hash != pair.anchor_id.digest {
            return Err(PublicationPairError::AnchorMismatch("payloadHash"));
        }
        if anchor.cut_size != dependent.cut_size
            || anchor.cut_root != dependent.cut_root
            || anchor.identity_size != dependent.identity_size
            || anchor.identity_root != dependent.identity_root
        {
            return Err(PublicationPairError::CutMismatch("pair.fields"));
        }
        let anchor_native_root = typed_from_checkpoint(self.pins.native, &anchor.native_root)
            .ok_or(PublicationPairError::InvalidInput("anchor.nativeRoot"))?;
        let dependent_native_root = typed_from_checkpoint(self.pins.native, &dependent.native_root)
            .ok_or(PublicationPairError::InvalidInput("dependent.nativeRoot"))?;
        let anchor_identity_root =
            typed_from_checkpoint(self.pins.native, &anchor.identity_root)
                .ok_or(PublicationPairError::InvalidInput("anchor.identityRoot"))?;
        let dependent_cut_root = typed_from_checkpoint(self.pins.native, &dependent.cut_root)
            .ok_or(PublicationPairError::InvalidInput("dependent.cutRoot"))?;
        if input.cut.cut_root.alg != alg(self.pins.native)
            || input.cut.identity_root.alg != alg(self.pins.native)
        {
            return Err(PublicationPairError::CutMismatch("algorithm"));
        }
        if anchor.size != input.cut.identity_size
            || anchor_native_root != input.cut.identity_root
            || anchor.identity_size != input.cut.identity_size
            || anchor_identity_root != input.cut.identity_root
            || dependent.size != input.cut.cut_size
            || dependent_native_root != input.cut.cut_root
            || dependent.cut_size != input.cut.cut_size
            || dependent_cut_root != input.cut.cut_root
        {
            return Err(PublicationPairError::CutMismatch("durable"));
        }
        if anchor.checkpoint_ms > dependent.checkpoint_ms
            || anchor.covered_through_ms != dependent.covered_through_ms
            || anchor.covered_through_ms > dependent.checkpoint_ms
        {
            return Err(PublicationPairError::InvalidInput("time"));
        }
        if state.reservation.is_none()
            && cause == PublicationCause::IdleTick
            && now_ms != state.next_idle_tick_ms
        {
            return Err(PublicationPairError::TickNotDue {
                expected_ms: state.next_idle_tick_ms,
                actual_ms: now_ms,
            });
        }
        if anchor.covered_through_ms < state.coverage_ms {
            return Err(PublicationPairError::MonotonicityViolation(
                "coveredThroughMs",
            ));
        }
        self.check_progress(state.anchor_progress.as_ref(), &anchor, "anchor")?;
        self.check_progress(state.dependent_progress.as_ref(), &dependent, "dependent")?;
        Ok(ValidatedPair {
            checkpoint_ms: anchor.checkpoint_ms,
            covered_through_ms: anchor.covered_through_ms,
            anchor,
            dependent,
            anchor_payload: input.anchor_payload.to_vec(),
            dependent_payload: input.dependent_payload.to_vec(),
            pair,
        })
    }

    fn check_progress(
        &self,
        previous: Option<&Progress>,
        next: &CheckpointV2,
        field: &'static str,
    ) -> Result<(), PublicationPairError> {
        let Some(previous) = previous else {
            return Ok(());
        };
        let root = typed_from_checkpoint(self.pins.native, &next.native_root)
            .ok_or(PublicationPairError::InvalidInput("nativeRoot"))?;
        let cut_root = typed_from_checkpoint(self.pins.native, &next.cut_root)
            .ok_or(PublicationPairError::InvalidInput("cutRoot"))?;
        if next.size < previous.size
            || next.cut_size < previous.cut_size
            || next.heartbeat_serial <= previous.serial
        {
            return Err(PublicationPairError::MonotonicityViolation(field));
        }
        if (next.size == previous.size && root != previous.root)
            || (next.cut_size == previous.cut_size && cut_root != previous.cut_root)
        {
            return Err(PublicationPairError::MonotonicityViolation(field));
        }
        Ok(())
    }

    fn leaf_hash(&self, payload: &[u8]) -> Vec<u8> {
        let mut preimage = Vec::with_capacity(payload.len().saturating_add(1));
        preimage.push(LEAF_PREFIX);
        preimage.extend_from_slice(payload);
        sha256(&preimage)
    }

    fn node_hash(&self, left: &[u8], right: &[u8]) -> Vec<u8> {
        let mut preimage =
            Vec::with_capacity(left.len().saturating_add(right.len()).saturating_add(1));
        preimage.push(NODE_PREFIX);
        preimage.extend_from_slice(left);
        preimage.extend_from_slice(right);
        sha256(&preimage)
    }

    #[allow(clippy::arithmetic_side_effects)]
    fn append_frontier(
        &self,
        frontier: &mut Vec<Vec<u8>>,
        old_size: u64,
        leaf_hash: Vec<u8>,
    ) -> Result<Vec<SubtreeNode>, PublicationPairError> {
        let mut hash = leaf_hash;
        let merges = old_size.trailing_ones();
        let mut width = 1u64;
        let mut formed = Vec::new();
        for _ in 0..merges {
            let Some(left) = frontier.pop() else {
                return Err(PublicationPairError::InvalidState("frontier.shape"));
            };
            hash = self.node_hash(&left, &hash);
            width = width
                .checked_mul(2)
                .ok_or(PublicationPairError::InvalidState("frontier.bound"))?;
            let end = old_size
                .checked_add(1)
                .ok_or(PublicationPairError::InvalidState("frontier.bound"))?;
            let start = end
                .checked_sub(width)
                .ok_or(PublicationPairError::InvalidState("frontier.shape"))?;
            formed.push(SubtreeNode {
                start,
                width,
                hash: hash.clone(),
            });
        }
        if frontier.len() >= MAX_FRONTIER_HASHES {
            return Err(PublicationPairError::InvalidState("frontier.bound"));
        }
        frontier.push(hash);
        Ok(formed)
    }

    fn frontier_root(&self, frontier: &[Vec<u8>]) -> Result<Vec<u8>, PublicationPairError> {
        if frontier.is_empty() {
            return Ok(sha256(&[]));
        }
        let mut iter = frontier.iter().rev();
        let Some(mut acc) = iter.next().cloned() else {
            return Err(PublicationPairError::InvalidState("frontier.empty"));
        };
        for left in iter {
            acc = self.node_hash(left, &acc);
        }
        Ok(acc)
    }

    fn build_head(
        &self,
        state: &State,
        validated: &ValidatedPair,
    ) -> Result<PublicationHead, PublicationPairError> {
        let mut frontier = state.frontier.clone();
        let anchor_leaf = self.leaf_hash(&validated.anchor_payload);
        self.append_frontier(&mut frontier, state.tree_size, anchor_leaf)?;
        let dependent_leaf = self.leaf_hash(&validated.dependent_payload);
        self.append_frontier(
            &mut frontier,
            state.tree_size.saturating_add(1),
            dependent_leaf,
        )?;
        let root = self.frontier_root(&frontier)?;
        let identity_root =
            typed_from_checkpoint(self.pins.native, &validated.anchor.identity_root)
                .ok_or(PublicationPairError::InvalidInput("identityRoot"))?;
        let cut_root = typed_from_checkpoint(self.pins.native, &validated.anchor.cut_root)
            .ok_or(PublicationPairError::InvalidInput("cutRoot"))?;
        Ok(PublicationHead {
            tree_size: state.tree_size.saturating_add(2),
            tree_root: root,
            frontier,
            anchor_position: validated.pair.anchor_position,
            anchor_payload_id: validated.pair.anchor_id.clone(),
            dependent_position: validated.pair.dependent_position,
            dependent_payload_id: validated.pair.dependent_id.clone(),
            identity_size: validated.anchor.identity_size,
            identity_root,
            cut_size: validated.anchor.cut_size,
            cut_root,
            heartbeat_serial: validated.anchor.heartbeat_serial,
            checkpoint_ms: validated.checkpoint_ms,
            covered_through_ms: validated.covered_through_ms,
        })
    }

    fn complete_state(
        &self,
        state: &mut State,
        validated: &ValidatedPair,
        head: &PublicationHead,
    ) -> Result<(), PublicationPairError> {
        let next_idle_tick_ms = state
            .reservation
            .as_ref()
            .ok_or(PublicationPairError::InvalidState("reservation.missing"))?
            .next_idle_tick_ms;
        let root = typed_from_checkpoint(self.pins.native, &validated.anchor.native_root)
            .ok_or(PublicationPairError::InvalidInput("anchor.nativeRoot"))?;
        let cut_root = typed_from_checkpoint(self.pins.native, &validated.anchor.cut_root)
            .ok_or(PublicationPairError::InvalidInput("anchor.cutRoot"))?;
        let dependent_root =
            typed_from_checkpoint(self.pins.native, &validated.dependent.native_root)
                .ok_or(PublicationPairError::InvalidInput("dependent.nativeRoot"))?;
        let dependent_cut_root =
            typed_from_checkpoint(self.pins.native, &validated.dependent.cut_root)
                .ok_or(PublicationPairError::InvalidInput("dependent.cutRoot"))?;
        state.anchor_progress = Some(Progress {
            size: validated.anchor.size,
            root,
            cut_size: validated.anchor.cut_size,
            cut_root,
            serial: validated.anchor.heartbeat_serial,
        });
        state.dependent_progress = Some(Progress {
            size: validated.dependent.size,
            root: dependent_root,
            cut_size: validated.dependent.cut_size,
            cut_root: dependent_cut_root,
            serial: validated.dependent.heartbeat_serial,
        });
        state.coverage_ms = validated.covered_through_ms;
        state.tree_size = head.tree_size;
        state.tree_root = head.tree_root.clone();
        state.frontier = head.frontier.clone();
        state.completed_head = Some(
            state
                .reservation
                .as_ref()
                .ok_or(PublicationPairError::InvalidState("reservation.missing"))?
                .ready_head
                .clone(),
        );
        state.last_pair = Some(validated.pair.clone());
        state.reservation = None;
        if let Some(next_idle_tick_ms) = next_idle_tick_ms {
            state.next_idle_tick_ms = next_idle_tick_ms;
        }
        Ok(())
    }

    fn preflight_completed_head(&mut self, state: &State) -> Result<(), PublicationPairError> {
        let head_path = self.paths.head().clone();
        let existing = self.read_object(&head_path, MAX_PUBLICATION_HEAD_BYTES)?;
        match (state.completed_head.as_deref(), existing.as_deref()) {
            (None, None) => Ok(()),
            (Some(expected), Some(actual)) if expected == actual => Ok(()),
            _ => Err(PublicationPairError::ForkHaltConflictingHead),
        }
    }

    fn preflight_leaf(
        &mut self,
        position: u64,
        payload: &[u8],
    ) -> Result<(), PublicationPairError> {
        let path = self.paths.leaf_path(position)?;
        let existing = read_object_probe(&mut self.storage, &path, payload.len().saturating_add(1))
            .map_err(PublicationPairError::Storage)?;
        if existing.as_deref() == Some(payload) || existing.is_none() {
            Ok(())
        } else {
            Err(PublicationPairError::ForkHaltOccupiedLeaf { position })
        }
    }

    fn clock_pins(&self, state: &State) -> Result<PublicationClockPins, PublicationPairError> {
        let mut checkpoint_ms = None;
        let mut heartbeat_serial = None;
        if let Some(bytes) = &state.completed_head {
            let head = PublicationHead::decode(bytes, &self.pins)?;
            if head.tree_size != state.tree_size
                || head.tree_root != state.tree_root
                || head.frontier != state.frontier
                || head.covered_through_ms != state.coverage_ms
            {
                return Err(PublicationPairError::InvalidState("completedHead"));
            }
            checkpoint_ms = Some(head.checkpoint_ms);
            heartbeat_serial = Some(head.heartbeat_serial);
        }
        Ok(PublicationClockPins {
            complete_tree_size: state.tree_size,
            complete_tree_root: state.tree_root.clone(),
            covered_through_ms: state.coverage_ms,
            checkpoint_ms,
            heartbeat_serial,
            next_idle_tick_ms: state.next_idle_tick_ms,
        })
    }

    fn inspect_head_recovery(
        &mut self,
        state: &State,
    ) -> Result<PublicationHeadRecovery, PublicationPairError> {
        let head_path = self.paths.head().clone();
        let Some(existing) = self.read_object(&head_path, MAX_PUBLICATION_HEAD_BYTES)? else {
            return Ok(if state.completed_head.is_some() {
                PublicationHeadRecovery::Conflict
            } else {
                PublicationHeadRecovery::Missing
            });
        };
        if state.completed_head.as_deref() == Some(existing.as_slice()) {
            return Ok(PublicationHeadRecovery::Prior);
        }
        let ready = state.reservation.as_ref().and_then(|reservation| {
            if reservation.stage == Stage::ReadyToAdvertise {
                Some(reservation.ready_head.as_slice())
            } else {
                None
            }
        });
        if ready == Some(existing.as_slice()) {
            return Ok(PublicationHeadRecovery::Ready);
        }
        if PublicationHead::decode(&existing, &self.pins).is_err() {
            Ok(PublicationHeadRecovery::Malformed)
        } else {
            Ok(PublicationHeadRecovery::Conflict)
        }
    }

    fn inspect_reserved_leaf(
        &mut self,
        position: u64,
        expected: &TypedId,
        hasher: &dyn NativeHasher,
    ) -> Result<PublicationLeafRecovery, PublicationPairError> {
        let path = self.paths.leaf_path(position)?;
        let Some(bytes) = read_object_probe(
            &mut self.storage,
            &path,
            MAX_PUBLICATION_LEAF_BYTES.saturating_add(1),
        )
        .map_err(PublicationPairError::Storage)?
        else {
            return Ok(PublicationLeafRecovery::Missing);
        };
        let digest = self.hash(hasher, &bytes, "recovery.leaf")?;
        if digest == expected.digest {
            Ok(PublicationLeafRecovery::Exact)
        } else {
            Ok(PublicationLeafRecovery::Conflict)
        }
    }

    fn read_object(
        &mut self,
        path: &StoragePath,
        limit: usize,
    ) -> Result<Option<Vec<u8>>, PublicationPairError> {
        read_object_limited(&mut self.storage, path, limit).map_err(PublicationPairError::Storage)
    }

    fn read_state(&mut self) -> Result<Option<State>, PublicationPairError> {
        let state_path = self.paths.state().clone();
        let Some(bytes) = self.read_object(&state_path, MAX_PUBLICATION_STATE_BYTES)? else {
            return Ok(None);
        };
        let state = State::decode(&bytes, &self.pins)?;
        state.validate_invariants()?;
        Ok(Some(state))
    }

    fn write_state(
        &mut self,
        state: &State,
        expected: Option<(u64, pqvcs_server_foundation::storage::FenceToken)>,
    ) -> Result<PublishReceipt, PublicationPairError> {
        let bytes = state
            .encode(&self.pins)
            .map_err(PublicationPairError::StateCodec)?;
        let receipt = match expected {
            Some((generation, fence)) => self
                .storage
                .publish(
                    self.paths.state(),
                    &bytes,
                    PublishMode::ReplaceExpected { generation, fence },
                )
                .map_err(publication_conflict)?,
            None => self
                .storage
                .publish(self.paths.state(), &bytes, PublishMode::NoReplace)
                .map_err(publication_conflict)?,
        };
        let state_path = self.paths.state().clone();
        self.verify_exact_object(&state_path, &bytes)?;
        let parent = self.paths.state().parent();
        self.storage
            .sync_dir(&parent)
            .map_err(PublicationPairError::Storage)?;
        Ok(receipt)
    }

    fn pair_subtree_nodes(
        &self,
        state: &State,
        validated: &ValidatedPair,
    ) -> Result<Vec<SubtreeNode>, PublicationPairError> {
        let mut frontier = state.frontier.clone();
        let anchor_leaf = self.leaf_hash(&validated.anchor_payload);
        let mut nodes = self.append_frontier(&mut frontier, state.tree_size, anchor_leaf)?;
        let dependent_leaf = self.leaf_hash(&validated.dependent_payload);
        nodes.extend(self.append_frontier(
            &mut frontier,
            state.tree_size.saturating_add(1),
            dependent_leaf,
        )?);
        Ok(nodes)
    }

    fn ensure_subtree(&mut self, node: &SubtreeNode) -> Result<(), PublicationPairError> {
        let path = self.paths.subtree_path(node.start, node.width)?;
        match self.storage.create_exclusive(&path, &node.hash) {
            Ok(()) => {}
            Err(StorageFailure::AlreadyExists) => {}
            Err(error) => return Err(PublicationPairError::Storage(error)),
        }
        let actual = read_object_probe(&mut self.storage, &path, 33)
            .map_err(PublicationPairError::Storage)?
            .ok_or(PublicationPairError::Storage(StorageFailure::Corrupted))?;
        if actual != node.hash {
            return Err(PublicationPairError::ForkHaltOccupiedLeaf {
                position: node.start,
            });
        }
        let parent = path.parent();
        self.storage
            .sync_dir(&parent)
            .map_err(PublicationPairError::Storage)
    }

    fn ensure_leaf(&mut self, position: u64, payload: &[u8]) -> Result<(), PublicationPairError> {
        let path = self.paths.leaf_path(position)?;
        match self.storage.create_exclusive(&path, payload) {
            Ok(()) => {}
            Err(StorageFailure::AlreadyExists) => {}
            Err(error) => return Err(PublicationPairError::Storage(error)),
        }
        let actual = read_object_probe(&mut self.storage, &path, payload.len().saturating_add(1))
            .map_err(PublicationPairError::Storage)?
            .ok_or(PublicationPairError::Storage(StorageFailure::Corrupted))?;
        if actual != payload {
            return Err(PublicationPairError::ForkHaltOccupiedLeaf { position });
        }
        let parent = path.parent();
        self.storage
            .sync_dir(&parent)
            .map_err(PublicationPairError::Storage)
    }

    fn ensure_advertised_head(
        &mut self,
        state: &State,
        bytes: &[u8],
        head: &PublicationHead,
    ) -> Result<Option<PublishReceipt>, PublicationPairError> {
        let head_path = self.paths.head().clone();
        let expected_metadata = self.storage.object_metadata(&head_path);
        match self.read_object(&head_path, MAX_PUBLICATION_HEAD_BYTES)? {
            Some(existing) if existing == bytes => {
                let parent = self.paths.head().parent();
                self.storage
                    .sync_dir(&parent)
                    .map_err(PublicationPairError::Storage)?;
                return Ok(None);
            }
            Some(existing) => {
                let existing_head = PublicationHead::decode(&existing, &self.pins)?;
                if state.completed_head.as_deref() != Some(existing.as_slice())
                    || existing_head.tree_size >= head.tree_size
                    || existing_head.tree_size != state.tree_size
                    || existing_head.tree_root != state.tree_root
                    || existing_head.frontier != state.frontier
                {
                    return Err(PublicationPairError::ForkHaltConflictingHead);
                }
            }
            None => {
                if state.tree_size != 0 {
                    return Err(PublicationPairError::ForkHaltConflictingHead);
                }
            }
        }
        let receipt = match expected_metadata {
            Ok((generation, fence)) => self
                .storage
                .publish(
                    self.paths.head(),
                    bytes,
                    PublishMode::ReplaceExpected { generation, fence },
                )
                .map_err(publication_conflict)?,
            Err(StorageFailure::NotFound) => self
                .storage
                .publish(self.paths.head(), bytes, PublishMode::NoReplace)
                .map_err(publication_conflict)?,
            Err(error) => return Err(PublicationPairError::Storage(error)),
        };
        self.verify_exact_object(&head_path, bytes)?;
        let parent = self.paths.head().parent();
        self.storage
            .sync_dir(&parent)
            .map_err(PublicationPairError::Storage)?;
        Ok(Some(receipt))
    }

    fn verify_exact_object(
        &mut self,
        path: &StoragePath,
        bytes: &[u8],
    ) -> Result<(), PublicationPairError> {
        let actual = self
            .read_object(path, bytes.len().saturating_add(1))?
            .ok_or(PublicationPairError::Storage(StorageFailure::Corrupted))?;
        if actual == bytes {
            Ok(())
        } else {
            Err(PublicationPairError::Storage(StorageFailure::Corrupted))
        }
    }
}

fn publication_conflict(error: StorageFailure) -> PublicationPairError {
    match error {
        StorageFailure::AlreadyExists
        | StorageFailure::GenerationMismatch { .. }
        | StorageFailure::FenceMismatch { .. } => PublicationPairError::PublicationConflict(error),
        other => PublicationPairError::Storage(other),
    }
}

fn read_object_limited<S: StorageFs>(
    storage: &mut S,
    path: &StoragePath,
    limit: usize,
) -> Result<Option<Vec<u8>>, StorageFailure> {
    read_object_with_mode(storage, path, limit, false)
}

fn read_object_probe<S: StorageFs>(
    storage: &mut S,
    path: &StoragePath,
    limit: usize,
) -> Result<Option<Vec<u8>>, StorageFailure> {
    read_object_with_mode(storage, path, limit, true)
}

fn read_object_with_mode<S: StorageFs>(
    storage: &mut S,
    path: &StoragePath,
    limit: usize,
    stop_at_limit: bool,
) -> Result<Option<Vec<u8>>, StorageFailure> {
    use pqvcs_server_foundation::storage::{
        read_bounded_object, BoundedReadError, BoundedReadOptions,
    };
    let mut options = BoundedReadOptions::new(8192, Some(limit));
    options.clamp_to_adapter_max = true;
    options.stop_at_limit = stop_at_limit;
    options.stop_on_short_read = false;
    match read_bounded_object(storage, path, options) {
        Ok(output) => Ok(Some(output.bytes)),
        Err(BoundedReadError::NotFoundAtStart) => Ok(None),
        Err(BoundedReadError::NotFoundMidRead) => Err(StorageFailure::NotFound),
        Err(BoundedReadError::ZeroReadBound | BoundedReadError::OffsetOverflow { .. }) => {
            Err(StorageFailure::BoundsExceeded)
        }
        Err(
            BoundedReadError::SizeLimitExceeded { .. }
            | BoundedReadError::ProtocolCountViolation { .. },
        ) => Err(StorageFailure::Corrupted),
        Err(BoundedReadError::Storage(error)) => Err(error),
    }
}
