//! Verified non-zero-epoch witness-quorum publication (M7 task 2.3).
//!
//! This module is the verified successor to the M4 epoch-zero publisher. It
//! does not weaken [`crate::witness_quorum::WitnessQuorumPins::validate`]:
//! every non-zero roster admitted here must be the exact roster carried by a
//! [`VerifiedRosterEpoch`] produced by signed transition verification. One
//! global publication floor is compare-and-published per log, while each epoch
//! also has an epoch-indexed state object using the same candidate
//! `witnessstate/v2` layout. The global floor is authoritative after a crash;
//! epoch state is repaired from it when a response was lost after the global
//! compare-and-publish.
//!
//! The floor `ID(root)` is the typed native digest of the dependent checkpoint
//! payload at the inclusive publication floor. That payload is itself decoded
//! and bound to the publication head before use, so the root cannot be an
//! unbound caller-supplied digest. Exact publisher receipts are immutable,
//! include the heartbeat serial and all exact evidence bytes, and are copied
//! byte-identically into the successor namespace at a cut. Counted operators
//! are stable roster operator IDs, not note keys, replicas or retries.

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt;

use aws_lc_rs::digest;

use crate::floor_custody::FloorStorageFs;
use crate::note_time::parse_publication_note;
use crate::publication_pair::PublicationPins;
use crate::witness_quorum::{
    strict_bundle, validate_strict_items, verify_note_signers, StrictTarget, WitnessQuorumError,
    WitnessQuorumInput, WitnessQuorumPins, WitnessQuorumReport, WitnessQuorumResponse,
    WitnessQuorumVerifiers,
};
use pqvcs_server_error::error::StorageFailure;
use pqvcs_server_foundation::config::Profile;
use pqvcs_server_foundation::rec_codec::{
    put_b, put_id, put_n, put_u64, Reader, RecordError, RecordErrorKind, TypedId,
};
use pqvcs_server_foundation::storage::{PublishMode, PublishReceipt, StorageFs, StoragePath};
use pqvcs_server_identity::checkpoint_v2::{self, CheckpointPin};
use pqvcs_server_ops::envelope_v2::NativeHash;
use pqvcs_wire::roster_transition::{
    RosterEpochScope, SignedTransitionPackage, VerifiedRosterEpoch,
};

/// Candidate epoch-indexed witness state tag, including its terminal NUL.
pub const STATE_TAG: &[u8] = b"pqvcs/witnessstate/v2\0";
/// Candidate exact publisher-receipt tag, including its terminal NUL.
pub const RECEIPT_TAG: &[u8] = b"pqvcs/witnessreceipt/v2\0";
/// Candidate durable publication-intent tag, including its terminal NUL.
pub(crate) const INTENT_TAG: &[u8] = b"pqvcs/witnessintent/v2\0";
/// Maximum bytes in one v2 floor/state object.
pub const MAX_STATE_BYTES: usize = 16_384;
/// Maximum bytes in one v2 publisher receipt.
pub const MAX_RECEIPT_BYTES: usize = 1_048_576;
/// Maximum bytes in one durable publication intent.
pub const MAX_INTENT_BYTES: usize = 4_096;
/// Maximum intent objects scanned while closing an epoch.
pub const MAX_INTENT_SCAN: usize = 1_024;

fn sha384(bytes: &[u8]) -> [u8; 48] {
    let digest = digest::digest(&digest::SHA384, bytes);
    let mut out = [0u8; 48];
    out.copy_from_slice(digest.as_ref());
    out
}

fn zero_id(native: NativeHash) -> TypedId {
    let alg = native.hash_alg();
    TypedId {
        alg,
        digest: vec![0; alg.width()],
    }
}

fn overlap(left: &StoragePath, right: &StoragePath) -> bool {
    let left: Vec<_> = left.segments().collect();
    let right: Vec<_> = right.segments().collect();
    let n = left.len().min(right.len());
    left.get(..n) == right.get(..n)
}

fn hex64(value: u64) -> String {
    format!("{value:016x}")
}

fn child(directory: &StoragePath, name: &str) -> Result<StoragePath, WitnessQuorumV2Error> {
    let mut bytes = directory.as_bytes();
    if !bytes.is_empty() {
        bytes.push(b'/');
    }
    bytes.extend_from_slice(name.as_bytes());
    StoragePath::parse(&bytes).map_err(|_| WitnessQuorumV2Error::InvalidConfig("paths"))
}

fn epoch_child(directory: &StoragePath, epoch: u64) -> Result<StoragePath, WitnessQuorumV2Error> {
    child(directory, &hex64(epoch))
}

fn size_child(
    directory: &StoragePath,
    epoch: u64,
    size: u64,
) -> Result<StoragePath, WitnessQuorumV2Error> {
    child(&epoch_child(directory, epoch)?, &hex64(size))
}

/// Relative storage locations used by the verified v2 publisher.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessQuorumV2Paths {
    global_floor: StoragePath,
    epoch_states: StoragePath,
    notes: StoragePath,
    strict: StoragePath,
    receipts: StoragePath,
    intents: StoragePath,
    transitions: StoragePath,
}

impl WitnessQuorumV2Paths {
    /// Creates disjoint paths for the authoritative floor and evidence namespaces.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        global_floor: StoragePath,
        epoch_states: StoragePath,
        notes: StoragePath,
        strict: StoragePath,
        receipts: StoragePath,
        intents: StoragePath,
        transitions: StoragePath,
    ) -> Result<Self, WitnessQuorumV2Error> {
        let paths = [
            &global_floor,
            &epoch_states,
            &notes,
            &strict,
            &receipts,
            &intents,
            &transitions,
        ];
        if global_floor.is_root() {
            return Err(WitnessQuorumV2Error::InvalidConfig("paths"));
        }
        for (index, left) in paths.iter().enumerate() {
            for right in paths.iter().skip(index.saturating_add(1)) {
                if overlap(left, right) {
                    return Err(WitnessQuorumV2Error::InvalidConfig("paths"));
                }
            }
        }
        Ok(Self {
            global_floor,
            epoch_states,
            notes,
            strict,
            receipts,
            intents,
            transitions,
        })
    }

    /// Authoritative global per-log floor object.
    pub const fn global_floor(&self) -> &StoragePath {
        &self.global_floor
    }

    /// Mutable epoch-indexed state object for `epoch`.
    pub fn epoch_state_path(&self, epoch: u64) -> Result<StoragePath, WitnessQuorumV2Error> {
        epoch_child(&self.epoch_states, epoch)
    }

    /// Immutable exact signed-note path for `epoch` and publication tree size.
    pub fn note_path(&self, epoch: u64, size: u64) -> Result<StoragePath, WitnessQuorumV2Error> {
        size_child(&self.notes, epoch, size)
    }

    /// Immutable strict-evidence bundle path for `epoch` and publication tree size.
    pub fn strict_path(&self, epoch: u64, size: u64) -> Result<StoragePath, WitnessQuorumV2Error> {
        size_child(&self.strict, epoch, size)
    }

    /// Immutable exact publisher receipt path for `epoch` and publication tree size.
    pub fn receipt_path(&self, epoch: u64, size: u64) -> Result<StoragePath, WitnessQuorumV2Error> {
        size_child(&self.receipts, epoch, size)
    }

    /// Immutable durable intent path for `epoch` and publication tree size.
    pub fn intent_path(&self, epoch: u64, size: u64) -> Result<StoragePath, WitnessQuorumV2Error> {
        size_child(&self.intents, epoch, size)
    }

    /// Directory scanned for outstanding intents in one epoch.
    pub fn intent_epoch_dir(&self, epoch: u64) -> Result<StoragePath, WitnessQuorumV2Error> {
        epoch_child(&self.intents, epoch)
    }

    /// Immutable signed transition package path for the successor epoch.
    pub fn transition_package_path(&self, epoch: u64) -> Result<StoragePath, WitnessQuorumV2Error> {
        child(&epoch_child(&self.transitions, epoch)?, "package")
    }

    /// Immutable predecessor floor snapshot path for the successor epoch.
    pub fn transition_predecessor_path(
        &self,
        epoch: u64,
    ) -> Result<StoragePath, WitnessQuorumV2Error> {
        child(&epoch_child(&self.transitions, epoch)?, "predecessor")
    }
}

/// Why verified v2 publication or cutover was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WitnessQuorumV2Error {
    /// Configuration is internally inconsistent.
    InvalidConfig(&'static str),
    /// A quorum validation or exact-evidence rule from the base publisher failed.
    Quorum(WitnessQuorumError),
    /// The supplied verified epoch is not the authoritative active epoch.
    EpochMismatch {
        /// Epoch supplied by the caller.
        supplied: u64,
        /// Epoch in the authoritative global floor.
        active: u64,
    },
    /// Transition authorization, package linkage or exact cut binding failed.
    InvalidTransition(&'static str),
    /// The cut is behind, ahead of or ambiguous relative to committed state.
    InvalidCut(&'static str),
    /// A durable intent exists beyond the requested cut.
    UnresolvedPublication {
        /// Epoch containing the intent.
        epoch: u64,
        /// Publication tree size named by the intent.
        size: u64,
    },
    /// The new counted quorum intersects the predecessor quorum in too few operators.
    IntersectionInsufficient {
        /// Required distinct-operator overlap.
        required: u64,
        /// Observed distinct-operator overlap.
        seen: u64,
    },
    /// A durable floor or receipt contradicts the claimed publication.
    ForkHaltEvidence,
    /// State bytes are malformed.
    StateCodec(RecordError),
    /// Receipt bytes are malformed or semantically inconsistent.
    ReceiptCodec(RecordError),
    /// Stored state violates a semantic invariant.
    InvalidState(&'static str),
    /// Compare-and-publish precondition was lost.
    PublishConflict(StorageFailure),
    /// Storage failed for a non-conflict reason.
    Storage(StorageFailure),
}

impl WitnessQuorumV2Error {
    /// Stable machine-readable refusal code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidConfig(_) => "ERR_WITNESS_V2_CONFIG",
            Self::Quorum(error) => error.code(),
            Self::EpochMismatch { .. } => "ERR_WITNESS_V2_EPOCH_MISMATCH",
            Self::InvalidTransition(_) => "ERR_WITNESS_V2_TRANSITION",
            Self::InvalidCut(_) => "ERR_WITNESS_V2_CUT",
            Self::UnresolvedPublication { .. } => "ERR_WITNESS_V2_UNRESOLVED_PUBLICATION",
            Self::IntersectionInsufficient { .. } => "ERR_WITNESS_V2_INTERSECTION_INSUFFICIENT",
            Self::ForkHaltEvidence => "ERR_WITNESS_QUORUM_FORK_HALT_EVIDENCE",
            Self::StateCodec(error) | Self::ReceiptCodec(error) => error.kind.code(),
            Self::InvalidState(_) => "ERR_WITNESS_V2_STATE",
            Self::PublishConflict(error) | Self::Storage(error) => error.code(),
        }
    }
}

impl fmt::Display for WitnessQuorumV2Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.code())
    }
}
impl Error for WitnessQuorumV2Error {}

impl From<WitnessQuorumError> for WitnessQuorumV2Error {
    fn from(error: WitnessQuorumError) -> Self {
        Self::Quorum(error)
    }
}

/// Static publication pins shared by every epoch in one roster lineage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessQuorumV2Pins {
    /// Native checkpoint pair and publication origin pins.
    pub publication: PublicationPins,
    /// Publisher note verifier key, separate from every operator key.
    pub publisher_note_key: Vec<u8>,
}

impl WitnessQuorumV2Pins {
    /// Builds base quorum pins for exactly one verified roster epoch.
    pub fn pins_for_epoch(
        &self,
        verified: &VerifiedRosterEpoch,
    ) -> Result<WitnessQuorumPins, WitnessQuorumV2Error> {
        self.publication
            .check()
            .map_err(|_| WitnessQuorumV2Error::InvalidConfig("publication"))?;
        let roster = verified.roster();
        let scope = verified.scope();
        if roster.origin != self.publication.origin
            || scope.origin != self.publication.origin
            || roster.log != scope.publication_log
            || verified.profiles() != &self.publication.profiles
            || self.publisher_note_key.is_empty()
        {
            return Err(WitnessQuorumV2Error::InvalidConfig("scope"));
        }
        roster
            .encode()
            .map_err(|_| WitnessQuorumV2Error::InvalidConfig("roster"))?;
        roster
            .admit(&self.publication.profiles)
            .map_err(|_| WitnessQuorumV2Error::InvalidConfig("admission"))?;
        roster
            .check_publisher(&self.publisher_note_key)
            .map_err(|_| WitnessQuorumV2Error::InvalidConfig("publisher"))?;
        Ok(WitnessQuorumPins {
            publication: self.publication.clone(),
            roster: roster.clone(),
            publisher_note_key: self.publisher_note_key.clone(),
        })
    }
}

/// Canonical scope bytes nested in `witnessstate/v2`.
pub fn encode_roster_scope(scope: &RosterEpochScope) -> Result<Vec<u8>, WitnessQuorumV2Error> {
    let mut out = Vec::new();
    put_b(&mut out, &scope.authority_domain).map_err(WitnessQuorumV2Error::StateCodec)?;
    put_b(&mut out, &scope.journal).map_err(WitnessQuorumV2Error::StateCodec)?;
    put_b(&mut out, &scope.repository).map_err(WitnessQuorumV2Error::StateCodec)?;
    put_b(&mut out, &scope.team).map_err(WitnessQuorumV2Error::StateCodec)?;
    put_b(&mut out, &scope.target).map_err(WitnessQuorumV2Error::StateCodec)?;
    put_b(&mut out, &scope.origin).map_err(WitnessQuorumV2Error::StateCodec)?;
    Ok(out)
}

/// Decoded candidate `witnessstate/v2` floor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessQuorumFloor {
    /// Canonical nested roster-lineage scope bytes.
    pub scope: Vec<u8>,
    /// Publication log identifier.
    pub publication_log: [u8; 16],
    /// Exact publication origin bytes.
    pub origin: Vec<u8>,
    /// Roster epoch active at this floor.
    pub epoch: u64,
    /// SHA-384 of the exact active roster bytes.
    pub roster_digest: [u8; 48],
    /// Transition ID that authorized the active epoch.
    pub transition_id: [u8; 48],
    /// Inclusive publication tree size.
    pub size: u64,
    /// Typed native root at the floor.
    pub root: TypedId,
    /// SHA-384 of the exact receipt at the floor.
    pub receipt_digest: [u8; 48],
    /// Stable operator IDs counted at the floor.
    pub counted_operators: BTreeSet<[u8; 16]>,
    /// Logical CAS fence generation for this floor.
    pub fence: u64,
}

impl WitnessQuorumFloor {
    fn genesis(pins: &WitnessQuorumV2Pins, verified: &VerifiedRosterEpoch) -> Self {
        Self {
            scope: encode_roster_scope(verified.scope()).unwrap_or_default(),
            publication_log: verified.scope().publication_log,
            origin: verified.scope().origin.clone(),
            epoch: verified.roster().epoch,
            roster_digest: verified.roster_digest(),
            transition_id: verified.transition_id(),
            size: 0,
            root: zero_id(pins.publication.native),
            receipt_digest: [0; 48],
            counted_operators: BTreeSet::new(),
            fence: 1,
        }
    }

    fn encode(&self) -> Result<Vec<u8>, WitnessQuorumV2Error> {
        let mut out = Vec::from(STATE_TAG);
        put_b(&mut out, &self.scope).map_err(WitnessQuorumV2Error::StateCodec)?;
        put_b(&mut out, &self.publication_log).map_err(WitnessQuorumV2Error::StateCodec)?;
        put_b(&mut out, &self.origin).map_err(WitnessQuorumV2Error::StateCodec)?;
        put_u64(&mut out, self.epoch);
        put_b(&mut out, &self.roster_digest).map_err(WitnessQuorumV2Error::StateCodec)?;
        put_b(&mut out, &self.transition_id).map_err(WitnessQuorumV2Error::StateCodec)?;
        put_u64(&mut out, self.size);
        put_id(&mut out, &self.root).map_err(WitnessQuorumV2Error::StateCodec)?;
        put_b(&mut out, &self.receipt_digest).map_err(WitnessQuorumV2Error::StateCodec)?;
        put_n(&mut out, self.counted_operators.len()).map_err(WitnessQuorumV2Error::StateCodec)?;
        for operator in &self.counted_operators {
            put_b(&mut out, operator).map_err(WitnessQuorumV2Error::StateCodec)?;
        }
        put_u64(&mut out, self.fence);
        Ok(out)
    }

    fn decode(bytes: &[u8]) -> Result<Self, WitnessQuorumV2Error> {
        if bytes.len() > MAX_STATE_BYTES {
            return Err(WitnessQuorumV2Error::InvalidState("bytes"));
        }
        let mut r = Reader::new(bytes);
        (|| {
            r.tag(STATE_TAG)?;
            let scope = r.b()?.bytes.to_vec();
            let publication_log = r.d()?;
            let origin = r.b()?.bytes.to_vec();
            let epoch = r.u64()?;
            let roster_digest = r.k()?;
            let transition_id = r.k()?;
            let size = r.u64()?;
            let root = r.id()?;
            let receipt_digest = r.k()?;
            let count = r.count(20)?;
            let mut operators = BTreeSet::new();
            for _ in 0..count {
                let operator = r.d()?;
                if !operators.insert(operator) {
                    return Err(r.error_here(RecordErrorKind::InvalidValue));
                }
            }
            let fence = r.u64()?;
            r.finish()?;
            Ok(Self {
                scope,
                publication_log,
                origin,
                epoch,
                roster_digest,
                transition_id,
                size,
                root,
                receipt_digest,
                counted_operators: operators,
                fence,
            })
        })()
        .map_err(WitnessQuorumV2Error::StateCodec)
    }

    fn validate_shape(&self) -> Result<(), WitnessQuorumV2Error> {
        if self.fence == 0 {
            return Err(WitnessQuorumV2Error::InvalidState("fence"));
        }
        if self.size == 0 && (self.receipt_digest != [0; 48] || !self.counted_operators.is_empty())
        {
            return Err(WitnessQuorumV2Error::InvalidState("genesis"));
        }
        if self.size != 0 && self.receipt_digest == [0; 48] {
            return Err(WitnessQuorumV2Error::InvalidState("receiptDigest"));
        }
        Ok(())
    }

    fn binding_equal(&self, other: &Self) -> bool {
        self.scope == other.scope
            && self.publication_log == other.publication_log
            && self.origin == other.origin
            && self.epoch == other.epoch
            && self.roster_digest == other.roster_digest
            && self.transition_id == other.transition_id
            && self.size == other.size
            && self.root == other.root
            && self.receipt_digest == other.receipt_digest
            && self.counted_operators == other.counted_operators
    }
}

/// Exact durable publisher receipt bytes and their decoded publication facts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessPublisherReceipt {
    /// Roster epoch at publication.
    pub epoch: u64,
    /// Publication tree size.
    pub size: u64,
    /// SHA-256 publication tree root.
    pub tree_root: Vec<u8>,
    /// Typed native floor root (dependent checkpoint payload ID).
    pub root: TypedId,
    /// Head heartbeat serial.
    pub heartbeat_serial: u64,
    /// Counted stable operators.
    pub operators: BTreeSet<[u8; 16]>,
    /// Exact complete signed note bytes.
    pub signed_note: Vec<u8>,
    /// Exact detached strict evidence items.
    pub strict_items: Vec<Vec<u8>>,
    /// Canonical exact receipt bytes.
    pub bytes: Vec<u8>,
}

impl WitnessPublisherReceipt {
    #[allow(clippy::too_many_arguments)]
    fn encode_new(
        scope: &[u8],
        publication_log: [u8; 16],
        origin: &[u8],
        epoch: u64,
        roster_digest: [u8; 48],
        transition_id: [u8; 48],
        size: u64,
        tree_root: &[u8],
        root: &TypedId,
        heartbeat_serial: u64,
        operators: &BTreeSet<[u8; 16]>,
        signed_note: &[u8],
        strict_items: &[Vec<u8>],
    ) -> Result<Self, WitnessQuorumV2Error> {
        let mut out = Vec::from(RECEIPT_TAG);
        put_b(&mut out, scope).map_err(WitnessQuorumV2Error::ReceiptCodec)?;
        put_b(&mut out, &publication_log).map_err(WitnessQuorumV2Error::ReceiptCodec)?;
        put_b(&mut out, origin).map_err(WitnessQuorumV2Error::ReceiptCodec)?;
        put_u64(&mut out, epoch);
        put_b(&mut out, &roster_digest).map_err(WitnessQuorumV2Error::ReceiptCodec)?;
        put_b(&mut out, &transition_id).map_err(WitnessQuorumV2Error::ReceiptCodec)?;
        put_u64(&mut out, size);
        put_b(&mut out, tree_root).map_err(WitnessQuorumV2Error::ReceiptCodec)?;
        put_id(&mut out, root).map_err(WitnessQuorumV2Error::ReceiptCodec)?;
        put_u64(&mut out, heartbeat_serial);
        put_n(&mut out, operators.len()).map_err(WitnessQuorumV2Error::ReceiptCodec)?;
        for operator in operators {
            put_b(&mut out, operator).map_err(WitnessQuorumV2Error::ReceiptCodec)?;
        }
        put_b(&mut out, signed_note).map_err(WitnessQuorumV2Error::ReceiptCodec)?;
        put_n(&mut out, strict_items.len()).map_err(WitnessQuorumV2Error::ReceiptCodec)?;
        for item in strict_items {
            put_b(&mut out, item).map_err(WitnessQuorumV2Error::ReceiptCodec)?;
        }
        Ok(Self {
            epoch,
            size,
            tree_root: tree_root.to_vec(),
            root: root.clone(),
            heartbeat_serial,
            operators: operators.clone(),
            signed_note: signed_note.to_vec(),
            strict_items: strict_items.to_vec(),
            bytes: out,
        })
    }

    /// Decodes exact receipt bytes without trusting any claimed field.
    pub fn decode(bytes: &[u8]) -> Result<Self, WitnessQuorumV2Error> {
        if bytes.len() > MAX_RECEIPT_BYTES {
            return Err(WitnessQuorumV2Error::ReceiptCodec(RecordError::new(
                RecordErrorKind::Malformed,
                0,
            )));
        }
        let mut r = Reader::new(bytes);
        (|| {
            r.tag(RECEIPT_TAG)?;
            r.b()?;
            r.d()?;
            r.b()?;
            let epoch = r.u64()?;
            r.k()?;
            r.k()?;
            let size = r.u64()?;
            let tree_root = r.b()?.bytes.to_vec();
            let root = r.id()?;
            let heartbeat_serial = r.u64()?;
            let count = r.count(20)?;
            let mut operators = BTreeSet::new();
            for _ in 0..count {
                let operator = r.d()?;
                if !operators.insert(operator) {
                    return Err(r.error_here(RecordErrorKind::InvalidValue));
                }
            }
            let signed_note = r.b()?.bytes.to_vec();
            let strict_count = r.count(5)?;
            let mut strict_items = Vec::with_capacity(strict_count);
            for _ in 0..strict_count {
                strict_items.push(r.b()?.bytes.to_vec());
            }
            r.finish()?;
            if tree_root.len() != 32 || signed_note.is_empty() {
                return Err(r.error_here(RecordErrorKind::InvalidValue));
            }
            Ok(Self {
                epoch,
                size,
                tree_root,
                root,
                heartbeat_serial,
                operators,
                signed_note,
                strict_items,
                bytes: bytes.to_vec(),
            })
        })()
        .map_err(WitnessQuorumV2Error::ReceiptCodec)
    }
}

/// Successful verified publication report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessQuorumV2Report {
    /// Base quorum evidence report consumed by the hosted coordinator.
    pub quorum: WitnessQuorumReport,
    /// Exact canonical publisher receipt.
    pub receipt: WitnessPublisherReceipt,
    /// SHA-384 of the exact receipt bytes.
    pub receipt_digest: [u8; 48],
    /// Distinct-operator overlap with the predecessor counted set.
    pub intersection_size: u64,
    /// Authoritative global-floor publish receipt.
    pub global_receipt: PublishReceipt,
    /// Epoch-state publish receipt.
    pub epoch_receipt: PublishReceipt,
}

/// Whether a publication invocation advanced the authoritative floor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WitnessQuorumV2Outcome {
    /// A new exact publication became durable.
    Published(Box<WitnessQuorumV2Report>),
    /// An exact prior publication was recovered; no second logical effect occurred.
    Duplicate(Box<WitnessPublisherReceipt>),
}

/// Result of closing one epoch and activating its verified successor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessCutoverReport {
    /// Successor epoch now authoritative in the global floor.
    pub epoch: u64,
    /// Inclusive publication floor carried across the cut.
    pub size: u64,
    /// Typed root carried across the cut.
    pub root: TypedId,
    /// SHA-384 of the exact predecessor receipt carried across the cut.
    pub receipt_digest: [u8; 48],
    /// Authoritative global-floor publish receipt.
    pub global_receipt: PublishReceipt,
    /// Whether an equal competing activation was already durable.
    pub inert: bool,
}

/// Sans-I/O verified v2 witness-quorum publisher and cutover coordinator.
#[derive(Debug)]
pub struct WitnessQuorumPublisherV2<S> {
    storage: S,
    paths: WitnessQuorumV2Paths,
    pins: WitnessQuorumV2Pins,
}

impl<S: FloorStorageFs> WitnessQuorumPublisherV2<S> {
    /// Creates a publisher after validating static path and publication pins.
    pub fn new(
        storage: S,
        paths: WitnessQuorumV2Paths,
        pins: WitnessQuorumV2Pins,
    ) -> Result<Self, WitnessQuorumV2Error> {
        pins.publication
            .check()
            .map_err(|_| WitnessQuorumV2Error::InvalidConfig("publication"))?;
        if pins.publisher_note_key.is_empty() {
            return Err(WitnessQuorumV2Error::InvalidConfig("publisher"));
        }
        Ok(Self {
            storage,
            paths,
            pins,
        })
    }

    /// Mutably borrows storage for deterministic fault control.
    pub fn storage_mut(&mut self) -> &mut S {
        &mut self.storage
    }

    /// Consumes this publisher and returns storage.
    pub fn into_storage(self) -> S {
        self.storage
    }

    /// Reads and validates the authoritative global floor.
    pub fn read_global_floor(
        &mut self,
    ) -> Result<Option<WitnessQuorumFloor>, WitnessQuorumV2Error> {
        let path = self.paths.global_floor().clone();
        let Some(bytes) = read_object(&mut self.storage, &path, MAX_STATE_BYTES)? else {
            return Ok(None);
        };
        let floor = WitnessQuorumFloor::decode(&bytes)?;
        floor.validate_shape()?;
        Ok(Some(floor))
    }

    /// Initializes the independently verified epoch-zero genesis floor.
    ///
    /// Equal competing genesis initializations are inert; unequal initial state
    /// is a conflict rather than an adaptation.
    pub fn initialize_genesis(
        &mut self,
        verified: &VerifiedRosterEpoch,
    ) -> Result<PublishReceipt, WitnessQuorumV2Error> {
        if verified.roster().epoch != 0 || verified.cut().is_some() {
            return Err(WitnessQuorumV2Error::InvalidTransition("genesis"));
        }
        self.pins.pins_for_epoch(verified)?;
        let floor = WitnessQuorumFloor::genesis(&self.pins, verified);
        let bytes = floor.encode()?;
        match self
            .storage
            .publish(self.paths.global_floor(), &bytes, PublishMode::NoReplace)
        {
            Ok(receipt) => {
                self.storage
                    .sync_dir(&self.paths.global_floor().parent())
                    .map_err(WitnessQuorumV2Error::Storage)?;
                self.write_epoch_state_bytes(verified.roster().epoch, &bytes, None)?;
                Ok(receipt)
            }
            Err(StorageFailure::AlreadyExists) => {
                let global_path = self.paths.global_floor().clone();
                self.expect_exact(&global_path, &bytes)?;
                let metadata = self
                    .storage
                    .object_metadata(self.paths.global_floor())
                    .map_err(WitnessQuorumV2Error::Storage)?;
                Ok(PublishReceipt {
                    generation: metadata.0,
                    fence: metadata.1,
                })
            }
            Err(error) => Err(WitnessQuorumV2Error::Storage(error)),
        }
    }

    /// Closes the active epoch at its exact verified cut and activates the successor.
    ///
    /// The transition package and exact predecessor floor snapshot are immutable
    /// before the global CAS. An equal already-durable successor activation is
    /// inert. Any committed publication beyond the cut, an intent beyond the
    /// cut, a missing predecessor receipt, or an ambiguous predecessor pointer
    /// freezes the cutover.
    pub fn activate_successor(
        &mut self,
        successor: &VerifiedRosterEpoch,
        package_bytes: &[u8],
        final_old_receipt: &[u8],
    ) -> Result<WitnessCutoverReport, WitnessQuorumV2Error> {
        self.pins.pins_for_epoch(successor)?;
        let cut = successor
            .cut()
            .ok_or(WitnessQuorumV2Error::InvalidTransition("missingCut"))?;
        if cut.last_old_size == 0 {
            return Err(WitnessQuorumV2Error::InvalidCut("zero"));
        }
        let global_meta = self.global_metadata()?;
        let global = self
            .read_global_floor()?
            .ok_or(WitnessQuorumV2Error::InvalidTransition(
                "missingPredecessor",
            ))?;
        let scope_bytes = encode_roster_scope(successor.scope())?;
        if global.scope != scope_bytes
            || global.publication_log != successor.scope().publication_log
            || global.origin != successor.scope().origin
        {
            return Err(WitnessQuorumV2Error::InvalidTransition("scope"));
        }
        if global.epoch == successor.roster().epoch {
            if global.roster_digest == successor.roster_digest()
                && global.transition_id == successor.transition_id()
                && global.size == cut.last_old_size
                && global.root == cut.last_old_root
                && global.receipt_digest == cut.last_old_receipt
            {
                let successor_epoch = successor.roster().epoch;
                let bytes = global.encode()?;
                self.write_epoch_state_bytes(successor_epoch, &bytes, None)?;
                return Ok(WitnessCutoverReport {
                    epoch: global.epoch,
                    size: global.size,
                    root: global.root,
                    receipt_digest: global.receipt_digest,
                    global_receipt: PublishReceipt {
                        generation: global_meta.0,
                        fence: global_meta.1,
                    },
                    inert: true,
                });
            }
            return Err(WitnessQuorumV2Error::InvalidTransition(
                "competingSuccessor",
            ));
        }
        let expected_epoch = global
            .epoch
            .checked_add(1)
            .ok_or(WitnessQuorumV2Error::InvalidTransition("epochOverflow"))?;
        if successor.roster().epoch != expected_epoch {
            return Err(WitnessQuorumV2Error::InvalidTransition("epochStep"));
        }
        let package = SignedTransitionPackage::decode(package_bytes)
            .map_err(|_| WitnessQuorumV2Error::InvalidTransition("packageDecode"))?;
        let transition = &package.transition;
        let package_id =
            pqvcs_wire::roster_transition::RosterTransition::transition_id(&package.payload_bytes);
        if package_id != successor.transition_id()
            || transition.to_epoch != successor.roster().epoch
            || transition.to_roster != successor.roster_digest()
            || transition.from_epoch != global.epoch
            || transition.from_roster != global.roster_digest
            || transition.previous_transition != global.transition_id
            || transition.last_old_size != global.size
            || transition.last_old_root != global.root
            || transition.last_old_receipt != global.receipt_digest
        {
            return Err(WitnessQuorumV2Error::InvalidTransition("chain"));
        }
        if successor.continuity_floor() != global.size
            || cut.last_old_size != global.size
            || cut.last_old_root != global.root
            || cut.last_old_receipt != global.receipt_digest
        {
            return Err(WitnessQuorumV2Error::InvalidCut("mismatch"));
        }
        if sha384(final_old_receipt) != global.receipt_digest {
            return Err(WitnessQuorumV2Error::InvalidCut("receiptBytes"));
        }
        let receipt = WitnessPublisherReceipt::decode(final_old_receipt)?;
        if receipt.epoch != global.epoch
            || receipt.size != global.size
            || receipt.root != global.root
            || receipt.operators != global.counted_operators
        {
            return Err(WitnessQuorumV2Error::InvalidCut("receiptBinding"));
        }
        self.expect_exact(
            &self.paths.receipt_path(global.epoch, global.size)?,
            final_old_receipt,
        )?;
        let prior_quorum =
            successor
                .prior_quorum()
                .ok_or(WitnessQuorumV2Error::InvalidTransition(
                    "missingPriorQuorum",
                ))?;
        let prior_operators: BTreeSet<[u8; 16]> = prior_quorum.operators.iter().copied().collect();
        if global
            .counted_operators
            .iter()
            .any(|operator| !prior_operators.contains(operator))
            || u64::try_from(global.counted_operators.len()).unwrap_or(u64::MAX) < prior_quorum.q
        {
            return Err(WitnessQuorumV2Error::InvalidState("countedOperators"));
        }
        self.check_no_intents_after(global.epoch, global.size)?;

        let successor_epoch = successor.roster().epoch;
        let package_path = self.paths.transition_package_path(successor_epoch)?;
        let predecessor_path = self.paths.transition_predecessor_path(successor_epoch)?;
        let predecessor_bytes = global.encode()?;
        self.put_immutable(&package_path, package_bytes)?;
        self.put_immutable(&predecessor_path, &predecessor_bytes)?;
        self.put_immutable(
            &self.paths.receipt_path(successor_epoch, global.size)?,
            final_old_receipt,
        )?;

        let mut next = global.clone();
        next.epoch = successor_epoch;
        next.roster_digest = successor.roster_digest();
        next.transition_id = successor.transition_id();
        next.fence = global
            .fence
            .checked_add(1)
            .ok_or(WitnessQuorumV2Error::InvalidState("fenceOverflow"))?;
        let next_bytes = next.encode()?;
        let receipt_global = self.write_global_bytes(&next_bytes, Some(global_meta))?;
        self.write_epoch_state_bytes(successor_epoch, &next_bytes, None)?;
        Ok(WitnessCutoverReport {
            epoch: successor_epoch,
            size: next.size,
            root: next.root,
            receipt_digest: next.receipt_digest,
            global_receipt: receipt_global,
            inert: false,
        })
    }

    /// Validates, durably publishes or exactly recovers one signed-note quorum.
    pub fn publish_signed_note(
        &mut self,
        verified: &VerifiedRosterEpoch,
        input: WitnessQuorumInput<'_>,
        verifiers: WitnessQuorumVerifiers<'_>,
    ) -> Result<WitnessQuorumV2Outcome, WitnessQuorumV2Error> {
        let epoch_pins = self.pins.pins_for_epoch(verified)?;
        let global_meta = self.global_metadata()?;
        let global = self
            .read_global_floor()?
            .ok_or(WitnessQuorumV2Error::InvalidTransition("missingGenesis"))?;
        if global.epoch != verified.roster().epoch {
            return Err(WitnessQuorumV2Error::EpochMismatch {
                supplied: verified.roster().epoch,
                active: global.epoch,
            });
        }
        if global.roster_digest != verified.roster_digest()
            || global.transition_id != verified.transition_id()
        {
            return Err(WitnessQuorumV2Error::EpochMismatch {
                supplied: verified.roster().epoch,
                active: global.epoch,
            });
        }
        if global.scope != encode_roster_scope(verified.scope())?
            || global.publication_log != verified.scope().publication_log
            || global.origin != verified.scope().origin
        {
            return Err(WitnessQuorumV2Error::InvalidState("scope"));
        }
        let roster_operators: BTreeSet<[u8; 16]> = verified
            .roster()
            .operators
            .iter()
            .map(|operator| operator.id)
            .collect();
        if global
            .counted_operators
            .iter()
            .any(|operator| !roster_operators.contains(operator))
            || (!global.counted_operators.is_empty()
                && u64::try_from(global.counted_operators.len()).unwrap_or(u64::MAX)
                    < verified.roster().q)
        {
            return Err(WitnessQuorumV2Error::InvalidState("countedOperators"));
        }
        self.repair_epoch_state(verified.roster().epoch, &global)?;
        let epoch = verified.roster().epoch;
        let strict_required = self.pins.publication.profiles.contains(Profile::Strict);
        if !strict_required && !input.strict_items.is_empty() {
            return Err(WitnessQuorumError::InvalidInput("strictItems").into());
        }
        if input.signed_note.is_empty()
            || input.signed_note.len() > pqvcs_server_foundation::rec_codec::MAX_RECORD_BYTES
        {
            return Err(WitnessQuorumError::InvalidInput("signedNote").into());
        }
        let note = parse_publication_note(input.signed_note, 0)
            .map_err(|_| WitnessQuorumError::InvalidNote("parse"))?;
        if note.origin != self.pins.publication.origin {
            return Err(WitnessQuorumError::InvalidNote("origin").into());
        }
        if note.tree_size != input.head.tree_size {
            return Err(WitnessQuorumError::HeadMismatch("treeSize").into());
        }
        if note.root != input.head.tree_root.as_slice() {
            return Err(WitnessQuorumError::HeadMismatch("treeRoot").into());
        }
        if verified.continuity_floor() != 0 && note.tree_size <= verified.continuity_floor() {
            return Err(WitnessQuorumError::MonotonicityViolation("continuityFloor").into());
        }
        if note.tree_size < global.size {
            return Err(WitnessQuorumError::MonotonicityViolation("treeSize").into());
        }
        let prior_receipt = if global.size == 0 {
            None
        } else {
            let bytes = read_object(
                &mut self.storage,
                &self.paths.receipt_path(epoch, global.size)?,
                MAX_RECEIPT_BYTES,
            )?
            .ok_or(WitnessQuorumV2Error::InvalidState("missingFloorReceipt"))?;
            let receipt = WitnessPublisherReceipt::decode(&bytes)?;
            let receipt_epoch_valid =
                if verified.continuity_floor() == global.size && verified.continuity_floor() != 0 {
                    receipt
                        .epoch
                        .checked_add(1)
                        .is_some_and(|predecessor| predecessor == global.epoch)
                } else {
                    receipt.epoch == global.epoch
                };
            if sha384(&bytes) != global.receipt_digest
                || receipt.size != global.size
                || receipt.root != global.root
                || receipt.operators != global.counted_operators
                || !receipt_epoch_valid
            {
                return Err(WitnessQuorumV2Error::InvalidState("floorReceipt"));
            }
            Some(receipt)
        };
        if let Some(prior) = &prior_receipt {
            if input.head.heartbeat_serial < prior.heartbeat_serial {
                return Err(WitnessQuorumError::MonotonicityViolation("heartbeatSerial").into());
            }
        }

        let operators = verify_note_signers(&epoch_pins, &note, input.signed_note, verifiers.notes)
            .map_err(WitnessQuorumV2Error::Quorum)?;
        let anchor = self.target(
            input.anchor_payload,
            &self.pins.publication.identity,
            input.head.anchor_position,
            &input.head.anchor_payload_id,
            verifiers.native,
        )?;
        if input.head.heartbeat_serial != anchor.checkpoint.heartbeat_serial {
            return Err(WitnessQuorumError::HeadMismatch("heartbeatSerial").into());
        }
        let dependent = self.target(
            input.dependent_payload,
            &self.pins.publication.dependent,
            input.head.dependent_position,
            &input.head.dependent_payload_id,
            verifiers.native,
        )?;
        let strict_heads = if strict_required {
            validate_strict_items(
                &epoch_pins,
                input.strict_items,
                &note,
                &[&anchor, &dependent],
                verifiers.native,
                verifiers.keys,
                verifiers.strict_signatures,
            )
            .map_err(WitnessQuorumV2Error::Quorum)?
        } else {
            Vec::new()
        };
        let root = input.head.dependent_payload_id.clone();
        let response = WitnessQuorumResponse {
            signed_note: input.signed_note.to_vec(),
            strict_items: input
                .strict_items
                .iter()
                .map(|item| item.to_vec())
                .collect(),
        };
        let receipt = WitnessPublisherReceipt::encode_new(
            &global.scope,
            global.publication_log,
            &global.origin,
            epoch,
            verified.roster_digest(),
            verified.transition_id(),
            note.tree_size,
            &input.head.tree_root,
            &root,
            input.head.heartbeat_serial,
            &operators,
            input.signed_note,
            &response.strict_items,
        )?;
        let receipt_digest = sha384(&receipt.bytes);

        if note.tree_size == global.size {
            if root == global.root && receipt_digest == global.receipt_digest {
                self.expect_exact(
                    &self.paths.receipt_path(epoch, note.tree_size)?,
                    &receipt.bytes,
                )?;
                self.expect_exact(
                    &self.paths.note_path(epoch, note.tree_size)?,
                    input.signed_note,
                )?;
                self.storage
                    .sync_dir(&self.paths.global_floor().parent())
                    .map_err(WitnessQuorumV2Error::Storage)?;
                return Ok(WitnessQuorumV2Outcome::Duplicate(Box::new(receipt)));
            }
            return Err(WitnessQuorumError::MonotonicityViolation("sameSizeFork").into());
        }

        if !global.counted_operators.is_empty() {
            let overlap = operators.intersection(&global.counted_operators).count();
            let seen = u64::try_from(overlap).unwrap_or(u64::MAX);
            let required = verified
                .roster()
                .f
                .checked_add(1)
                .ok_or(WitnessQuorumV2Error::InvalidConfig("f"))?;
            if seen < required {
                return Err(WitnessQuorumV2Error::IntersectionInsufficient { required, seen });
            }
        }

        let strict_bytes = strict_required
            .then(|| strict_bundle(input.strict_items))
            .transpose()
            .map_err(WitnessQuorumV2Error::Quorum)?;
        let intent = self.encode_intent(verified, note.tree_size, &root, receipt_digest)?;
        self.put_immutable(&self.paths.intent_path(epoch, note.tree_size)?, &intent)?;
        self.put_immutable(
            &self.paths.note_path(epoch, note.tree_size)?,
            input.signed_note,
        )?;
        if let Some(bytes) = &strict_bytes {
            self.put_immutable(&self.paths.strict_path(epoch, note.tree_size)?, bytes)?;
        }
        self.put_immutable(
            &self.paths.receipt_path(epoch, note.tree_size)?,
            &receipt.bytes,
        )?;

        let mut next = global.clone();
        next.size = note.tree_size;
        next.root = root;
        next.receipt_digest = receipt_digest;
        next.counted_operators = operators.clone();
        next.fence = global
            .fence
            .checked_add(1)
            .ok_or(WitnessQuorumV2Error::InvalidState("fenceOverflow"))?;
        let next_bytes = next.encode()?;
        let global_receipt = self.write_global_bytes(&next_bytes, Some(global_meta))?;
        let epoch_receipt = self.write_epoch_state_bytes(epoch, &next_bytes, None)?;
        Ok(WitnessQuorumV2Outcome::Published(Box::new(
            WitnessQuorumV2Report {
                quorum: WitnessQuorumReport {
                    tree_size: note.tree_size,
                    tree_root: input.head.tree_root.clone(),
                    required_operators: verified.roster().q,
                    operators,
                    strict_heads,
                    response,
                    state_receipt: epoch_receipt,
                },
                receipt,
                receipt_digest,
                intersection_size: u64::try_from(
                    next.counted_operators
                        .intersection(&global.counted_operators)
                        .count(),
                )
                .unwrap_or(u64::MAX),
                global_receipt,
                epoch_receipt,
            },
        )))
    }

    fn global_metadata(
        &mut self,
    ) -> Result<(u64, pqvcs_server_foundation::storage::FenceToken), WitnessQuorumV2Error> {
        self.storage
            .object_metadata(self.paths.global_floor())
            .map_err(WitnessQuorumV2Error::Storage)
    }

    fn repair_epoch_state(
        &mut self,
        epoch: u64,
        global: &WitnessQuorumFloor,
    ) -> Result<(), WitnessQuorumV2Error> {
        let path = self.paths.epoch_state_path(epoch)?;
        let bytes = read_object(&mut self.storage, &path, MAX_STATE_BYTES)?;
        let Some(bytes) = bytes else {
            self.write_epoch_state_bytes(epoch, &global.encode()?, None)?;
            return Ok(());
        };
        let state = WitnessQuorumFloor::decode(&bytes)?;
        state.validate_shape()?;
        if state.binding_equal(global) {
            return Ok(());
        }
        if state.epoch == epoch
            && global.epoch == epoch
            && state.size < global.size
            && state.transition_id == global.transition_id
            && state.roster_digest == global.roster_digest
        {
            self.write_epoch_state_bytes(epoch, &global.encode()?, None)?;
            return Ok(());
        }
        Err(WitnessQuorumV2Error::ForkHaltEvidence)
    }

    #[allow(clippy::too_many_arguments)]
    fn encode_intent(
        &self,
        verified: &VerifiedRosterEpoch,
        size: u64,
        root: &TypedId,
        receipt_digest: [u8; 48],
    ) -> Result<Vec<u8>, WitnessQuorumV2Error> {
        let mut out = Vec::from(INTENT_TAG);
        let scope = encode_roster_scope(verified.scope())?;
        put_b(&mut out, &scope).map_err(WitnessQuorumV2Error::StateCodec)?;
        put_b(&mut out, &verified.scope().publication_log)
            .map_err(WitnessQuorumV2Error::StateCodec)?;
        put_b(&mut out, &verified.scope().origin).map_err(WitnessQuorumV2Error::StateCodec)?;
        put_u64(&mut out, verified.roster().epoch);
        put_b(&mut out, &verified.roster_digest()).map_err(WitnessQuorumV2Error::StateCodec)?;
        put_b(&mut out, &verified.transition_id()).map_err(WitnessQuorumV2Error::StateCodec)?;
        put_u64(&mut out, size);
        put_id(&mut out, root).map_err(WitnessQuorumV2Error::StateCodec)?;
        put_b(&mut out, &receipt_digest).map_err(WitnessQuorumV2Error::StateCodec)?;
        if out.len() > MAX_INTENT_BYTES {
            return Err(WitnessQuorumV2Error::InvalidConfig("intent"));
        }
        Ok(out)
    }

    fn check_no_intents_after(&mut self, epoch: u64, cut: u64) -> Result<(), WitnessQuorumV2Error> {
        let prefix = self.paths.intent_epoch_dir(epoch)?;
        let Some(paths) = self
            .storage
            .list_prefix(&prefix, MAX_INTENT_SCAN)
            .map_err(WitnessQuorumV2Error::Storage)?
        else {
            return Err(WitnessQuorumV2Error::InvalidState("intentScanUnavailable"));
        };
        for path in paths {
            let Some(name) = path.segments().last() else {
                continue;
            };
            let Ok(name) = std::str::from_utf8(name) else {
                return Err(WitnessQuorumV2Error::InvalidState("intentPath"));
            };
            let Ok(size) = u64::from_str_radix(name, 16) else {
                return Err(WitnessQuorumV2Error::InvalidState("intentPath"));
            };
            if size > cut {
                return Err(WitnessQuorumV2Error::UnresolvedPublication { epoch, size });
            }
        }
        Ok(())
    }

    fn target(
        &self,
        payload: &[u8],
        pin: &CheckpointPin,
        position: u64,
        expected: &TypedId,
        native: &dyn crate::proof_preimage::NativeHasher,
    ) -> Result<StrictTarget, WitnessQuorumV2Error> {
        let checkpoint = checkpoint_v2::decode(payload, &self.pins.publication.profiles, pin)
            .map_err(|_| WitnessQuorumError::Checkpoint("decode"))?;
        if checkpoint.publication_position != position {
            return Err(WitnessQuorumError::Checkpoint("publicationPosition").into());
        }
        if checkpoint.origin != self.pins.publication.origin {
            return Err(WitnessQuorumError::Checkpoint("origin").into());
        }
        let algorithm = self.pins.publication.native.hash_alg();
        let digest = native
            .hash(algorithm, payload)
            .ok_or(WitnessQuorumError::Checkpoint("hashUnavailable"))?;
        if digest.len() != algorithm.width() {
            return Err(WitnessQuorumError::Checkpoint("hashWidth").into());
        }
        let payload_id = TypedId {
            alg: algorithm,
            digest,
        };
        if &payload_id != expected {
            return Err(WitnessQuorumError::Checkpoint("payloadId").into());
        }
        Ok(StrictTarget {
            checkpoint,
            payload_id,
            position,
        })
    }

    fn write_global_bytes(
        &mut self,
        bytes: &[u8],
        expected: Option<(u64, pqvcs_server_foundation::storage::FenceToken)>,
    ) -> Result<PublishReceipt, WitnessQuorumV2Error> {
        let mode = match expected {
            Some((generation, fence)) => PublishMode::ReplaceExpected { generation, fence },
            None => PublishMode::NoReplace,
        };
        let receipt = self
            .storage
            .publish(self.paths.global_floor(), bytes, mode)
            .map_err(publish_conflict)?;
        self.storage
            .sync_dir(&self.paths.global_floor().parent())
            .map_err(WitnessQuorumV2Error::Storage)?;
        Ok(receipt)
    }

    fn write_epoch_state_bytes(
        &mut self,
        epoch: u64,
        bytes: &[u8],
        expected: Option<(u64, pqvcs_server_foundation::storage::FenceToken)>,
    ) -> Result<PublishReceipt, WitnessQuorumV2Error> {
        let path = self.paths.epoch_state_path(epoch)?;
        let metadata = match expected {
            Some(value) => Some(value),
            None => match self.storage.object_metadata(&path) {
                Ok(value) => Some(value),
                Err(StorageFailure::NotFound) => None,
                Err(error) => return Err(WitnessQuorumV2Error::Storage(error)),
            },
        };
        let mode = match metadata {
            Some((generation, fence)) => PublishMode::ReplaceExpected { generation, fence },
            None => PublishMode::NoReplace,
        };
        let receipt = match self.storage.publish(&path, bytes, mode) {
            Ok(receipt) => receipt,
            Err(StorageFailure::AlreadyExists) if metadata.is_none() => {
                self.expect_exact(&path, bytes)?;
                let (generation, fence) = self
                    .storage
                    .object_metadata(&path)
                    .map_err(WitnessQuorumV2Error::Storage)?;
                PublishReceipt { generation, fence }
            }
            Err(error) => return Err(publish_conflict(error)),
        };
        self.storage
            .sync_dir(&path.parent())
            .map_err(WitnessQuorumV2Error::Storage)?;
        Ok(receipt)
    }

    fn put_immutable(
        &mut self,
        path: &StoragePath,
        bytes: &[u8],
    ) -> Result<(), WitnessQuorumV2Error> {
        match self.storage.create_exclusive(path, bytes) {
            Ok(()) | Err(StorageFailure::AlreadyExists) => {}
            Err(error) => return Err(WitnessQuorumV2Error::Storage(error)),
        }
        self.expect_exact(path, bytes)?;
        self.storage
            .sync_dir(&path.parent())
            .map_err(WitnessQuorumV2Error::Storage)
    }

    fn expect_exact(
        &mut self,
        path: &StoragePath,
        bytes: &[u8],
    ) -> Result<(), WitnessQuorumV2Error> {
        let actual = read_object(&mut self.storage, path, bytes.len().saturating_add(1))?
            .ok_or(WitnessQuorumV2Error::Storage(StorageFailure::Corrupted))?;
        if actual == bytes {
            Ok(())
        } else {
            Err(WitnessQuorumV2Error::ForkHaltEvidence)
        }
    }
}

fn publish_conflict(error: StorageFailure) -> WitnessQuorumV2Error {
    match error {
        StorageFailure::AlreadyExists
        | StorageFailure::GenerationMismatch { .. }
        | StorageFailure::FenceMismatch { .. } => WitnessQuorumV2Error::PublishConflict(error),
        other => WitnessQuorumV2Error::Storage(other),
    }
}

fn read_object<S: StorageFs>(
    storage: &mut S,
    path: &StoragePath,
    limit: usize,
) -> Result<Option<Vec<u8>>, WitnessQuorumV2Error> {
    use pqvcs_server_foundation::storage::{
        read_bounded_object, BoundedReadError, BoundedReadOptions,
    };
    let mut options = BoundedReadOptions::new(8192, Some(limit));
    options.clamp_to_adapter_max = true;
    options.stop_on_short_read = true;
    match read_bounded_object(storage, path, options) {
        Ok(output) => Ok(Some(output.bytes)),
        Err(BoundedReadError::NotFoundAtStart) => Ok(None),
        Err(BoundedReadError::NotFoundMidRead) => {
            Err(WitnessQuorumV2Error::Storage(StorageFailure::NotFound))
        }
        Err(BoundedReadError::ZeroReadBound | BoundedReadError::OffsetOverflow { .. }) => Err(
            WitnessQuorumV2Error::Storage(StorageFailure::BoundsExceeded),
        ),
        Err(
            BoundedReadError::SizeLimitExceeded { .. }
            | BoundedReadError::ProtocolCountViolation { .. },
        ) => Err(WitnessQuorumV2Error::Storage(StorageFailure::Corrupted)),
        Err(BoundedReadError::Storage(error)) => Err(WitnessQuorumV2Error::Storage(error)),
    }
}
