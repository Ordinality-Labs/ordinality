//! Durable witness-quorum validation for publication heads (task 4.2).
//!
//! The publisher-side core validates an exact signed publication note against
//! the pinned roster before the note may be returned. A roster operator counts
//! only when every pinned component note verifier key for that operator
//! verified the exact note bytes. Strict policy additionally requires a
//! distinct-operator strict witness quorum over each affected native head.
//! Exact evidence is immutable and is durable before the mutable monotonic
//! state and before any response is returned; resets and same-size conflicts
//! are refusals, never adaptation.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;

use aws_lc_rs::digest;

use crate::publication_pair::{PublicationHead, PublicationPins};
use pqvcs_server_error::error::StorageFailure;
use pqvcs_server_foundation::config::{Profile, ProfileSet};
use pqvcs_server_foundation::rec_codec::{
    put_b, put_u64, HashAlg, Reader, RecordError, RecordErrorKind, TypedId,
};
use pqvcs_server_foundation::storage::{PublishMode, PublishReceipt, StorageFs, StoragePath};
use pqvcs_server_identity::checkpoint_v2::{self, CheckpointKind, CheckpointPin, CheckpointV2};
use pqvcs_server_identity::identity_replay::KeyIdDerivation;
use pqvcs_server_ops_core::envelope_v2::NativeHash;
use pqvcs_server_ops_core::strict_witness::{
    self, StrictWitnessV1, UnpinnedStrictWitness, WitnessPin,
};
use pqvcs_server_proofs_core::note_time::{
    parse_publication_note, NoteSignatureVerifier, ParsedPublicationNote,
};
use pqvcs_server_proofs_core::proof_preimage::NativeHasher;
use pqvcs_server_proofs_core::strict_heads::StrictWitnessSignatureVerifier;
use pqvcs_server_proofs_custody::floor_custody::FloorStorageFs;
use pqvcs_wire::signer_roster::Roster;

const TAG: &[u8] = b"pqvcs/witness-quorum/state/v1\0";
const MAX_STATE_BYTES: usize = 4096;
const MAX_NOTE_BYTES: usize = pqvcs_server_foundation::rec_codec::MAX_RECORD_BYTES;
const MAX_STRICT_ITEMS: usize = 1024;
const ALG_STRICT: &[u8] = b"ML-DSA-87";

fn alg(native: NativeHash) -> HashAlg {
    match native {
        NativeHash::Sha384 => HashAlg::Sha384,
        NativeHash::Sha512 => HashAlg::Sha512,
    }
}

/// Relative storage locations for quorum state and exact evidence bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessQuorumPaths {
    state: StoragePath,
    notes: StoragePath,
    strict: StoragePath,
}

impl WitnessQuorumPaths {
    /// Creates disjoint state, note and strict-evidence paths.
    pub fn new(
        state: StoragePath,
        notes: StoragePath,
        strict: StoragePath,
    ) -> Result<Self, WitnessQuorumError> {
        if state.is_root()
            || overlap(&state, &notes)
            || overlap(&state, &strict)
            || overlap(&notes, &strict)
        {
            return Err(WitnessQuorumError::InvalidConfig("paths"));
        }
        Ok(Self {
            state,
            notes,
            strict,
        })
    }

    /// Mutable quorum-state object path.
    pub fn state(&self) -> &StoragePath {
        &self.state
    }

    /// Immutable exact signed-note path for a publication tree size.
    pub fn note_path(&self, tree_size: u64) -> Result<StoragePath, WitnessQuorumError> {
        child(&self.notes, tree_size)
    }

    /// Immutable strict-evidence bundle path for a publication tree size.
    pub fn strict_path(&self, tree_size: u64) -> Result<StoragePath, WitnessQuorumError> {
        child(&self.strict, tree_size)
    }
}

fn overlap(left: &StoragePath, right: &StoragePath) -> bool {
    let left: Vec<_> = left.segments().collect();
    let right: Vec<_> = right.segments().collect();
    let n = left.len().min(right.len());
    left.get(..n) == right.get(..n)
}

fn child(directory: &StoragePath, value: u64) -> Result<StoragePath, WitnessQuorumError> {
    let mut bytes = directory.as_bytes();
    if !bytes.is_empty() {
        bytes.push(b'/');
    }
    bytes.extend_from_slice(format!("{value:016x}").as_bytes());
    StoragePath::parse(&bytes).map_err(|_| WitnessQuorumError::InvalidConfig("paths"))
}

/// Why witness-quorum validation or persistence was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WitnessQuorumError {
    /// Configuration is internally inconsistent.
    InvalidConfig(&'static str),
    /// Caller input is internally inconsistent before storage is touched.
    InvalidInput(&'static str),
    /// Signed-note text is malformed or outside the pinned scope.
    InvalidNote(&'static str),
    /// A verified signer is not the publisher or a roster operator.
    UnknownSigner,
    /// The note verifier failed or returned an inconsistent boundary result.
    SignatureUnavailable,
    /// Fully signed distinct operators do not meet pinned quorum.
    QuorumNotMet {
        /// Required distinct operators.
        required: u64,
        /// Fully signed distinct operators.
        seen: u64,
    },
    /// Strict policy did not have a qualified strict witness set.
    StrictRequired(&'static str),
    /// A strict item is malformed, unqualified or not exactly scoped.
    StrictEvidence {
        /// Stable field or condition.
        field: &'static str,
        /// Zero-based strict item position.
        position: usize,
    },
    /// Checkpoint/v2 decoding or exact payload binding failed.
    Checkpoint(&'static str),
    /// The signed note does not bind the advertised publication head.
    HeadMismatch(&'static str),
    /// A counter, tree size or root moves backward or a same-size root changes.
    MonotonicityViolation(&'static str),
    /// Immutable evidence at a tree size is occupied by different bytes.
    ForkHaltEvidence,
    /// Mutable state bytes are malformed.
    StateCodec(RecordError),
    /// Stored state violates a semantic invariant.
    InvalidState(&'static str),
    /// Compare-and-publish precondition was lost.
    PublishConflict(StorageFailure),
    /// Storage failed for a non-conflict reason.
    Storage(StorageFailure),
}

impl WitnessQuorumError {
    /// Stable machine-readable refusal code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidConfig(_) => "ERR_WITNESS_QUORUM_CONFIG",
            Self::InvalidInput(_) => "ERR_WITNESS_QUORUM_INPUT",
            Self::InvalidNote(_) => "ERR_WITNESS_QUORUM_INVALID_NOTE",
            Self::UnknownSigner => "ERR_WITNESS_QUORUM_UNKNOWN_SIGNER",
            Self::SignatureUnavailable => "ERR_WITNESS_QUORUM_SIGNATURE_UNAVAILABLE",
            Self::QuorumNotMet { .. } => "ERR_WITNESS_QUORUM_NOT_MET",
            Self::StrictRequired(_) => "ERR_WITNESS_QUORUM_STRICT_REQUIRED",
            Self::StrictEvidence { .. } => "ERR_WITNESS_QUORUM_STRICT_EVIDENCE",
            Self::Checkpoint(_) => "ERR_WITNESS_QUORUM_CHECKPOINT",
            Self::HeadMismatch(_) => "ERR_WITNESS_QUORUM_HEAD_MISMATCH",
            Self::MonotonicityViolation(_) => "ERR_WITNESS_QUORUM_MONOTONICITY",
            Self::ForkHaltEvidence => "ERR_WITNESS_QUORUM_FORK_HALT_EVIDENCE",
            Self::StateCodec(error) => error.kind.code(),
            Self::InvalidState(_) => "ERR_WITNESS_QUORUM_STATE",
            Self::PublishConflict(error) | Self::Storage(error) => error.code(),
        }
    }
}

impl fmt::Display for WitnessQuorumError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.code())
    }
}
impl Error for WitnessQuorumError {}

/// Pinned publication and operator-roster configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessQuorumPins {
    /// Publication-pair scope and native checkpoint pins.
    pub publication: PublicationPins,
    /// Pinned immutable operator roster.
    pub roster: Roster,
    /// Exact publisher note verifier key bytes.
    pub publisher_note_key: Vec<u8>,
}

impl WitnessQuorumPins {
    /// Validates roster admission, epoch and publisher binding.
    pub fn validate(&self) -> Result<(), WitnessQuorumError> {
        self.publication
            .check()
            .map_err(|_| WitnessQuorumError::InvalidConfig("publication"))?;
        if self.roster.origin != self.publication.origin
            || self.roster.epoch != 0
            || self.publisher_note_key.is_empty()
        {
            return Err(WitnessQuorumError::InvalidConfig("scope"));
        }
        self.roster
            .encode()
            .map_err(|_| WitnessQuorumError::InvalidConfig("roster"))?;
        self.roster
            .admit(&self.publication.profiles)
            .map_err(|_| WitnessQuorumError::InvalidConfig("admission"))?;
        self.roster
            .check_publisher(&self.publisher_note_key)
            .map_err(|_| WitnessQuorumError::InvalidConfig("publisher"))?;
        Ok(())
    }

    fn strict_required(&self) -> bool {
        self.publication.profiles.contains(Profile::Strict)
    }

    fn roster_digest(&self) -> Result<Vec<u8>, RecordError> {
        Ok(digest::digest(&digest::SHA384, &self.roster.encode()?)
            .as_ref()
            .to_vec())
    }
}

/// One candidate signed note and detached strict-witness evidence.
pub struct WitnessQuorumInput<'a> {
    /// Advertised publication head the note must exactly bind.
    pub head: &'a PublicationHead,
    /// Exact anchor checkpoint payload bytes.
    pub anchor_payload: &'a [u8],
    /// Exact dependent checkpoint payload bytes.
    pub dependent_payload: &'a [u8],
    /// Complete C2SP signed note bytes.
    pub signed_note: &'a [u8],
    /// Detached strict evidence items, `B(payload)||B(sigAlg)||B(sig)`.
    pub strict_items: &'a [&'a [u8]],
}

impl fmt::Debug for WitnessQuorumInput<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WitnessQuorumInput")
            .field("strict_items", &self.strict_items.len())
            .finish_non_exhaustive()
    }
}

/// Injected verification and digest boundaries.
pub struct WitnessQuorumVerifiers<'a> {
    /// C2SP note verifier returning exact verifier-key byte strings.
    pub notes: &'a dyn NoteSignatureVerifier,
    /// Strict detached signature verifier.
    pub strict_signatures: &'a dyn StrictWitnessSignatureVerifier,
    /// Native payload digest implementation.
    pub native: &'a dyn NativeHasher,
    /// Key_ID derivation for strict typed public keys.
    pub keys: &'a dyn KeyIdDerivation,
}

impl fmt::Debug for WitnessQuorumVerifiers<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WitnessQuorumVerifiers")
            .finish_non_exhaustive()
    }
}

/// Qualified strict evidence for one affected native head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessStrictHead {
    /// Exact native checkpoint payload ID.
    pub payload: TypedId,
    /// Distinct operators whose strict signatures verified.
    pub operators: BTreeSet<[u8; 16]>,
}

/// Exact response bytes durable before being returned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessQuorumResponse {
    /// Exact complete signed note bytes.
    pub signed_note: Vec<u8>,
    /// Exact strict evidence items, empty under default policy.
    pub strict_items: Vec<Vec<u8>>,
}

/// Successful validation and durable publication report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessQuorumReport {
    /// Tree size bound by the note.
    pub tree_size: u64,
    /// SHA-256 publication tree root bound by the note.
    pub tree_root: Vec<u8>,
    /// Required distinct operators.
    pub required_operators: u64,
    /// Fully signed distinct operators.
    pub operators: BTreeSet<[u8; 16]>,
    /// Strict evidence per affected native head.
    pub strict_heads: Vec<WitnessStrictHead>,
    /// Exact response bytes.
    pub response: WitnessQuorumResponse,
    /// Quorum-state publish receipt.
    pub state_receipt: PublishReceipt,
}

/// Whether an invocation advanced durable quorum state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WitnessQuorumOutcome {
    /// New quorum state and exact response evidence were persisted.
    Published(Box<WitnessQuorumReport>),
    /// The exact complete input was already persisted; no state moved.
    Duplicate(Box<WitnessQuorumResponse>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct State {
    tree_size: u64,
    tree_root: Vec<u8>,
    note_digest32: Vec<u8>,
    heartbeat_serial: u64,
    strict_required: bool,
}

impl State {
    fn initial() -> Self {
        Self {
            tree_size: 0,
            tree_root: digest::digest(&digest::SHA256, &[]).as_ref().to_vec(),
            note_digest32: Vec::new(),
            heartbeat_serial: 0,
            strict_required: false,
        }
    }

    fn encode(&self, pins: &WitnessQuorumPins) -> Result<Vec<u8>, RecordError> {
        let mut out = Vec::new();
        out.extend_from_slice(TAG);
        put_u64(&mut out, 2);
        put_b(&mut out, &pins.publication.origin)?;
        put_b(&mut out, &pins.publication.identity.domain)?;
        put_b(&mut out, &pins.publication.identity.log)?;
        put_b(&mut out, &pins.publication.dependent.log)?;
        put_b(&mut out, alg(pins.publication.native).name())?;
        put_b(&mut out, &pins.roster_digest()?)?;
        put_b(&mut out, &pins.publisher_note_key)?;
        put_u64(&mut out, self.tree_size);
        put_b(&mut out, &self.tree_root)?;
        put_b(&mut out, &self.note_digest32)?;
        put_u64(&mut out, self.heartbeat_serial);
        put_u64(&mut out, u64::from(self.strict_required));
        Ok(out)
    }

    fn decode(bytes: &[u8], pins: &WitnessQuorumPins) -> Result<Self, WitnessQuorumError> {
        if bytes.len() > MAX_STATE_BYTES {
            return Err(WitnessQuorumError::InvalidState("bytes"));
        }
        let mut r = Reader::new(bytes);
        let roster_digest = pins
            .roster_digest()
            .map_err(WitnessQuorumError::StateCodec)?;
        (|| {
            r.tag(TAG)?;
            r.u64_in(&[2])?;
            if r.b()?.bytes != pins.publication.origin
                || r.d()? != pins.publication.identity.domain
                || r.d()? != pins.publication.identity.log
                || r.d()? != pins.publication.dependent.log
                || r.b()?.bytes != alg(pins.publication.native).name()
                || r.b()?.bytes != roster_digest
                || r.b()?.bytes != pins.publisher_note_key
            {
                return Err(r.error_here(RecordErrorKind::ScopeMismatch));
            }
            let tree_size = r.u64()?;
            let tree_root = r.b()?.bytes.to_vec();
            let note_digest32 = r.b()?.bytes.to_vec();
            let heartbeat_serial = r.u64()?;
            let strict_required = r.u64_in(&[0, 1])? == 1;
            r.finish()?;
            if tree_root.len() != 32 || (!note_digest32.is_empty() && note_digest32.len() != 32) {
                return Err(r.error_here(RecordErrorKind::InvalidValue));
            }
            Ok(Self {
                tree_size,
                tree_root,
                note_digest32,
                heartbeat_serial,
                strict_required,
            })
        })()
        .map_err(WitnessQuorumError::StateCodec)
    }

    fn validate_invariants(&self) -> Result<(), WitnessQuorumError> {
        if self.tree_size == 0 && (!self.note_digest32.is_empty() || self.heartbeat_serial != 0) {
            return Err(WitnessQuorumError::InvalidState("genesis"));
        }
        if self.tree_size != 0 && self.note_digest32.len() != 32 {
            return Err(WitnessQuorumError::InvalidState("noteDigest"));
        }
        Ok(())
    }
}

#[derive(Debug)]
#[doc(hidden)]
pub struct StrictTarget {
    /// Checkpoint bound to the strict target.
    pub checkpoint: CheckpointV2,
    /// Payload identifier bound to the strict target.
    pub payload_id: TypedId,
    /// Log position of the strict target.
    pub position: u64,
}

#[doc(hidden)]
pub fn validate_strict_items(
    pins: &WitnessQuorumPins,
    items: &[&[u8]],
    note: &ParsedPublicationNote,
    targets: &[&StrictTarget],
    native: &dyn NativeHasher,
    keys: &dyn KeyIdDerivation,
    strict_signatures: &dyn StrictWitnessSignatureVerifier,
) -> Result<Vec<WitnessStrictHead>, WitnessQuorumError> {
    if items.is_empty() {
        return Err(WitnessQuorumError::StrictRequired("missing"));
    }
    if items.len() > MAX_STRICT_ITEMS {
        return Err(WitnessQuorumError::StrictRequired("tooMany"));
    }
    let native_alg = alg(pins.publication.native);
    let note_digest = native
        .hash(native_alg, &note.note_text)
        .ok_or(WitnessQuorumError::StrictRequired("noteDigestUnavailable"))?;
    if note_digest.len() != native_alg.width() {
        return Err(WitnessQuorumError::StrictRequired("noteDigestWidth"));
    }
    let operator_keys = strict_operator_keys(&pins.roster, keys)?;
    let target_index: BTreeMap<TypedId, &StrictTarget> = targets
        .iter()
        .map(|target| (target.payload_id.clone(), *target))
        .collect();
    let mut by_head: BTreeMap<TypedId, BTreeSet<[u8; 16]>> = BTreeMap::new();
    let mut used = BTreeSet::new();
    for (position, item) in items.iter().enumerate() {
        if !used.insert(*item) {
            return Err(strict_error("duplicate", position));
        }
        let (decoded, payload, algorithm, signature) = strict_item(item, position)?;
        let statement = &decoded.statement;
        let head_id = statement_head_id(statement, native_alg)
            .ok_or_else(|| strict_error("nativeHeadPayload", position))?;
        let Some(target) = target_index.get(&head_id) else {
            return Err(strict_error("target", position));
        };
        check_statement(statement, target, &note_digest, &note.origin)
            .map_err(|field| strict_error(field, position))?;
        let witness_pin = WitnessPin {
            operators: &operator_keys,
            roster_epoch: pins.roster.epoch,
            domain: target.checkpoint.domain,
            log: target.checkpoint.log,
            kind: kind_code(&target.checkpoint),
            native_hash: native_alg.name(),
        };
        strict_witness::validate_unpinned(&decoded, &witness_pin)
            .map_err(|_| strict_error("pin", position))?;
        match strict_signatures
            .verify_strict_witness_signature(statement, payload, algorithm, signature)
        {
            Some(true) => {}
            Some(false) => return Err(strict_error("sig", position)),
            None => return Err(strict_error("sigAlg", position)),
        }
        if !by_head
            .entry(head_id)
            .or_default()
            .insert(statement.operator)
        {
            return Err(strict_error("duplicateOperator", position));
        }
    }
    let mut out = Vec::with_capacity(targets.len());
    for target in targets {
        let operators = by_head.get(&target.payload_id).cloned().unwrap_or_default();
        if u64::try_from(operators.len()).unwrap_or(u64::MAX) < pins.roster.q {
            return Err(WitnessQuorumError::StrictRequired("quorum"));
        }
        out.push(WitnessStrictHead {
            payload: target.payload_id.clone(),
            operators,
        });
    }
    Ok(out)
}

/// Sans-I/O durable witness-quorum publisher.
#[derive(Debug)]
pub struct WitnessQuorumPublisher<S> {
    storage: S,
    paths: WitnessQuorumPaths,
    pins: WitnessQuorumPins,
}

impl<S: FloorStorageFs> WitnessQuorumPublisher<S> {
    /// Creates a validator/publisher after validating paths and roster pins.
    pub fn new(
        storage: S,
        paths: WitnessQuorumPaths,
        pins: WitnessQuorumPins,
    ) -> Result<Self, WitnessQuorumError> {
        pins.validate()?;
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

    /// Validates and durably publishes one signed-note quorum response.
    pub fn publish_signed_note(
        &mut self,
        input: WitnessQuorumInput<'_>,
        verifiers: WitnessQuorumVerifiers<'_>,
    ) -> Result<WitnessQuorumOutcome, WitnessQuorumError> {
        let state_metadata = match self.storage.object_metadata(self.paths.state()) {
            Ok(metadata) => Some(metadata),
            Err(StorageFailure::NotFound) => None,
            Err(error) => return Err(WitnessQuorumError::Storage(error)),
        };
        let state = self.read_state()?.unwrap_or_else(State::initial);
        state.validate_invariants()?;
        let strict_required = self.pins.strict_required();
        if !strict_required && !input.strict_items.is_empty() {
            return Err(WitnessQuorumError::InvalidInput("strictItems"));
        }
        if input.signed_note.is_empty() || input.signed_note.len() > MAX_NOTE_BYTES {
            return Err(WitnessQuorumError::InvalidInput("signedNote"));
        }
        let note = parse_publication_note(input.signed_note, 0)
            .map_err(|_| WitnessQuorumError::InvalidNote("parse"))?;
        if note.origin != self.pins.publication.origin {
            return Err(WitnessQuorumError::InvalidNote("origin"));
        }
        if note.tree_size != input.head.tree_size {
            return Err(WitnessQuorumError::HeadMismatch("treeSize"));
        }
        if note.root != input.head.tree_root.as_slice() {
            return Err(WitnessQuorumError::HeadMismatch("treeRoot"));
        }
        self.check_monotonic(&state, &note, input.head)?;
        let operators = self.verify_note_quorum(&note, input.signed_note, verifiers.notes)?;
        let anchor = self.target(
            input.anchor_payload,
            &self.pins.publication.identity,
            input.head.anchor_position,
            &input.head.anchor_payload_id,
            verifiers.native,
        )?;
        if input.head.heartbeat_serial != anchor.checkpoint.heartbeat_serial {
            return Err(WitnessQuorumError::HeadMismatch("heartbeatSerial"));
        }
        let dependent = self.target(
            input.dependent_payload,
            &self.pins.publication.dependent,
            input.head.dependent_position,
            &input.head.dependent_payload_id,
            verifiers.native,
        )?;
        let strict_heads = if strict_required {
            self.verify_strict(
                input.strict_items,
                &note,
                &[&anchor, &dependent],
                &verifiers,
            )?
        } else {
            Vec::new()
        };

        let note_path = self.paths.note_path(note.tree_size)?;
        let strict_bundle = strict_required
            .then(|| strict_bundle(input.strict_items))
            .transpose()?;
        let response = WitnessQuorumResponse {
            signed_note: input.signed_note.to_vec(),
            strict_items: input
                .strict_items
                .iter()
                .map(|item| item.to_vec())
                .collect(),
        };
        let duplicate = state.tree_size == note.tree_size
            && state.tree_root == input.head.tree_root
            && state.note_digest32 == note.digest32;
        if duplicate {
            self.expect_exact(&note_path, input.signed_note)?;
            if let Some(bytes) = &strict_bundle {
                self.expect_exact(&self.paths.strict_path(note.tree_size)?, bytes)?;
            }
            self.storage
                .sync_dir(&self.paths.state().parent())
                .map_err(WitnessQuorumError::Storage)?;
            return Ok(WitnessQuorumOutcome::Duplicate(Box::new(response)));
        }

        self.put_immutable(&note_path, input.signed_note)?;
        if let Some(bytes) = &strict_bundle {
            self.put_immutable(&self.paths.strict_path(note.tree_size)?, bytes)?;
        }
        let next = State {
            tree_size: note.tree_size,
            tree_root: input.head.tree_root.clone(),
            note_digest32: note.digest32.to_vec(),
            heartbeat_serial: input.head.heartbeat_serial,
            strict_required,
        };
        let receipt = self.write_state(&next, state_metadata)?;
        Ok(WitnessQuorumOutcome::Published(Box::new(
            WitnessQuorumReport {
                tree_size: note.tree_size,
                tree_root: input.head.tree_root.clone(),
                required_operators: self.pins.roster.q,
                operators,
                strict_heads,
                response,
                state_receipt: receipt,
            },
        )))
    }

    fn check_monotonic(
        &self,
        state: &State,
        note: &ParsedPublicationNote,
        head: &PublicationHead,
    ) -> Result<(), WitnessQuorumError> {
        if note.tree_size < state.tree_size {
            return Err(WitnessQuorumError::MonotonicityViolation("treeSize"));
        }
        if note.tree_size == state.tree_size && state.tree_root != note.root {
            return Err(WitnessQuorumError::MonotonicityViolation("treeRoot"));
        }
        if head.heartbeat_serial < state.heartbeat_serial {
            return Err(WitnessQuorumError::MonotonicityViolation("heartbeatSerial"));
        }
        if state.strict_required && !self.pins.strict_required() {
            return Err(WitnessQuorumError::MonotonicityViolation("strictPolicy"));
        }
        Ok(())
    }

    fn verify_note_quorum(
        &self,
        note: &ParsedPublicationNote,
        signed_note: &[u8],
        verifier: &dyn NoteSignatureVerifier,
    ) -> Result<BTreeSet<[u8; 16]>, WitnessQuorumError> {
        let Some(keys) = verifier.verify_note_signers(&note.note_text, signed_note) else {
            return Err(WitnessQuorumError::SignatureUnavailable);
        };
        let mut seen_keys = BTreeSet::new();
        for key in keys {
            if !seen_keys.insert(key.clone()) {
                return Err(WitnessQuorumError::InvalidNote("duplicateSignerKey"));
            }
            let known = key == self.pins.publisher_note_key
                || self
                    .pins
                    .roster
                    .operators
                    .iter()
                    .any(|operator| operator.note_keys.iter().any(|pinned| pinned == &key));
            if !known {
                return Err(WitnessQuorumError::UnknownSigner);
            }
        }
        if !seen_keys.contains(&self.pins.publisher_note_key) {
            return Err(WitnessQuorumError::InvalidNote("publisher"));
        }
        let mut operators = BTreeSet::new();
        for operator in &self.pins.roster.operators {
            if operator
                .note_keys
                .iter()
                .all(|pinned| seen_keys.contains(pinned))
            {
                operators.insert(operator.id);
            }
        }
        let seen = u64::try_from(operators.len()).unwrap_or(u64::MAX);
        if seen < self.pins.roster.q {
            return Err(WitnessQuorumError::QuorumNotMet {
                required: self.pins.roster.q,
                seen,
            });
        }
        Ok(operators)
    }

    fn target(
        &self,
        payload: &[u8],
        pin: &CheckpointPin,
        position: u64,
        expected: &TypedId,
        native: &dyn NativeHasher,
    ) -> Result<StrictTarget, WitnessQuorumError> {
        let checkpoint = checkpoint_v2::decode(payload, &self.pins.publication.profiles, pin)
            .map_err(|_| WitnessQuorumError::Checkpoint("decode"))?;
        if checkpoint.publication_position != position {
            return Err(WitnessQuorumError::Checkpoint("publicationPosition"));
        }
        if checkpoint.origin != self.pins.publication.origin {
            return Err(WitnessQuorumError::Checkpoint("origin"));
        }
        let digest = native
            .hash(alg(self.pins.publication.native), payload)
            .ok_or(WitnessQuorumError::Checkpoint("hashUnavailable"))?;
        if digest.len() != alg(self.pins.publication.native).width() {
            return Err(WitnessQuorumError::Checkpoint("hashWidth"));
        }
        let payload_id = TypedId {
            alg: alg(self.pins.publication.native),
            digest,
        };
        if &payload_id != expected {
            return Err(WitnessQuorumError::Checkpoint("payloadId"));
        }
        Ok(StrictTarget {
            checkpoint,
            payload_id,
            position,
        })
    }

    fn verify_strict(
        &self,
        items: &[&[u8]],
        note: &ParsedPublicationNote,
        targets: &[&StrictTarget],
        verifiers: &WitnessQuorumVerifiers<'_>,
    ) -> Result<Vec<WitnessStrictHead>, WitnessQuorumError> {
        validate_strict_items(
            &self.pins,
            items,
            note,
            targets,
            verifiers.native,
            verifiers.keys,
            verifiers.strict_signatures,
        )
    }

    fn read_state(&mut self) -> Result<Option<State>, WitnessQuorumError> {
        let path = self.paths.state().clone();
        let Some(bytes) = read_object(&mut self.storage, &path, MAX_STATE_BYTES)? else {
            return Ok(None);
        };
        Ok(Some(State::decode(&bytes, &self.pins)?))
    }

    fn write_state(
        &mut self,
        state: &State,
        expected: Option<(u64, pqvcs_server_foundation::storage::FenceToken)>,
    ) -> Result<PublishReceipt, WitnessQuorumError> {
        let bytes = state
            .encode(&self.pins)
            .map_err(WitnessQuorumError::StateCodec)?;
        let path = self.paths.state().clone();
        let mode = match expected {
            Some((generation, fence)) => PublishMode::ReplaceExpected { generation, fence },
            None => PublishMode::NoReplace,
        };
        let receipt = self
            .storage
            .publish(&path, &bytes, mode)
            .map_err(publish_conflict)?;
        // The receipt identifies this write even if a later writer advances state.
        self.storage
            .sync_dir(&path.parent())
            .map_err(WitnessQuorumError::Storage)?;
        Ok(receipt)
    }

    fn put_immutable(
        &mut self,
        path: &StoragePath,
        bytes: &[u8],
    ) -> Result<(), WitnessQuorumError> {
        match self.storage.create_exclusive(path, bytes) {
            Ok(()) | Err(StorageFailure::AlreadyExists) => {}
            Err(error) => return Err(WitnessQuorumError::Storage(error)),
        }
        self.expect_exact(path, bytes)?;
        self.storage
            .sync_dir(&path.parent())
            .map_err(WitnessQuorumError::Storage)
    }

    fn expect_exact(&mut self, path: &StoragePath, bytes: &[u8]) -> Result<(), WitnessQuorumError> {
        let actual = read_object(&mut self.storage, path, bytes.len().saturating_add(1))?
            .ok_or(WitnessQuorumError::Storage(StorageFailure::Corrupted))?;
        if actual == bytes {
            Ok(())
        } else {
            Err(WitnessQuorumError::ForkHaltEvidence)
        }
    }
}

fn strict_error(field: &'static str, position: usize) -> WitnessQuorumError {
    WitnessQuorumError::StrictEvidence { field, position }
}

fn publish_conflict(error: StorageFailure) -> WitnessQuorumError {
    match error {
        StorageFailure::AlreadyExists
        | StorageFailure::GenerationMismatch { .. }
        | StorageFailure::FenceMismatch { .. } => WitnessQuorumError::PublishConflict(error),
        other => WitnessQuorumError::Storage(other),
    }
}

fn read_object<S: StorageFs>(
    storage: &mut S,
    path: &StoragePath,
    limit: usize,
) -> Result<Option<Vec<u8>>, WitnessQuorumError> {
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
            Err(WitnessQuorumError::Storage(StorageFailure::NotFound))
        }
        Err(BoundedReadError::ZeroReadBound | BoundedReadError::OffsetOverflow { .. }) => {
            Err(WitnessQuorumError::Storage(StorageFailure::BoundsExceeded))
        }
        Err(
            BoundedReadError::SizeLimitExceeded { .. }
            | BoundedReadError::ProtocolCountViolation { .. },
        ) => Err(WitnessQuorumError::Storage(StorageFailure::Corrupted)),
        Err(BoundedReadError::Storage(error)) => Err(WitnessQuorumError::Storage(error)),
    }
}

type StrictOperatorKeys = Vec<([u8; 16], [u8; 48])>;
type StrictItemParts<'a> = (UnpinnedStrictWitness, &'a [u8], &'a [u8], &'a [u8]);

fn strict_operator_keys(
    roster: &Roster,
    keys: &dyn KeyIdDerivation,
) -> Result<StrictOperatorKeys, WitnessQuorumError> {
    let mut out = Vec::with_capacity(roster.operators.len());
    for operator in &roster.operators {
        let typed = operator
            .strict_pk
            .as_deref()
            .ok_or(WitnessQuorumError::StrictRequired("strictTypedPK"))?;
        let mut r = Reader::new(typed);
        let algorithm = r
            .b()
            .map_err(|_| WitnessQuorumError::StrictRequired("strictTypedPK"))?;
        let public = r
            .b()
            .map_err(|_| WitnessQuorumError::StrictRequired("strictTypedPK"))?;
        r.finish()
            .map_err(|_| WitnessQuorumError::StrictRequired("strictTypedPK"))?;
        if algorithm.bytes != ALG_STRICT {
            return Err(WitnessQuorumError::StrictRequired("strictAlgorithm"));
        }
        let key_id = keys
            .key_id(algorithm.bytes, public.bytes)
            .ok_or(WitnessQuorumError::StrictRequired("strictKeyId"))?;
        out.push((operator.id, key_id));
    }
    Ok(out)
}

fn strict_item<'a>(
    bytes: &'a [u8],
    position: usize,
) -> Result<StrictItemParts<'a>, WitnessQuorumError> {
    let mut r = pqvcs_server_foundation::wire::Reader::new(bytes);
    let payload = r
        .b("payload")
        .map_err(|_| strict_error("payload", position))?;
    let algorithm = r
        .b("sigAlg")
        .map_err(|_| strict_error("sigAlg", position))?;
    let signature = r.b("sig").map_err(|_| strict_error("sig", position))?;
    r.finish()
        .map_err(|_| strict_error("trailingBytes", position))?;
    let decoded = strict_witness::decode_unpinned(payload, &ProfileSet::all())
        .map_err(|_| strict_error("decode", position))?;
    if algorithm != decoded.statement.header.algorithm {
        return Err(strict_error("sigAlg", position));
    }
    Ok((decoded, payload, algorithm, signature))
}

/// Re-verifies the cryptographic evidence carried by a public report at a
/// downstream receipt boundary. The report's operator sets are treated only
/// as claims and must equal the sets derived from pinned-key verification.
#[doc(hidden)]
pub fn verify_report_evidence(
    pins: &WitnessQuorumPins,
    report: &WitnessQuorumReport,
    expected_origin: &[u8],
    expected_heads: &[TypedId],
    verifiers: &WitnessQuorumVerifiers<'_>,
) -> Result<(), WitnessQuorumError> {
    let note = parse_publication_note(&report.response.signed_note, 0)
        .map_err(|_| WitnessQuorumError::InvalidNote("parse"))?;
    if note.origin != pins.publication.origin
        || note.origin != expected_origin
        || note.tree_size != report.tree_size
        || note.root != report.tree_root.as_slice()
    {
        return Err(WitnessQuorumError::HeadMismatch("report"));
    }
    let operators =
        verify_note_signers(pins, &note, &report.response.signed_note, verifiers.notes)?;
    if report.required_operators != pins.roster.q {
        return Err(WitnessQuorumError::InvalidInput("requiredOperators"));
    }
    if report.operators != operators {
        return Err(WitnessQuorumError::InvalidInput("operators"));
    }

    let strict_required = pins.strict_required();
    if !strict_required {
        if !report.response.strict_items.is_empty()
            || !report.strict_heads.is_empty()
            || !expected_heads.is_empty()
        {
            return Err(WitnessQuorumError::StrictRequired("unexpected"));
        }
        return Ok(());
    }
    if expected_heads.is_empty() {
        return Err(WitnessQuorumError::StrictRequired("missingHeads"));
    }
    if report.response.strict_items.is_empty() {
        return Err(WitnessQuorumError::StrictRequired("missing"));
    }
    if report.response.strict_items.len() > MAX_STRICT_ITEMS {
        return Err(WitnessQuorumError::StrictRequired("tooMany"));
    }
    let native_alg = alg(pins.publication.native);
    let note_digest = verifiers
        .native
        .hash(native_alg, &note.note_text)
        .filter(|digest| digest.len() == native_alg.width())
        .ok_or(WitnessQuorumError::StrictRequired("noteDigest"))?;
    let operator_keys = strict_operator_keys(&pins.roster, verifiers.keys)?;
    let required_pins = [pins.publication.identity, pins.publication.dependent];
    let mut by_head: BTreeMap<TypedId, (usize, BTreeSet<[u8; 16]>)> = BTreeMap::new();
    let mut used = BTreeSet::new();
    for (position, item) in report.response.strict_items.iter().enumerate() {
        if !used.insert(item.as_slice()) {
            return Err(strict_error("duplicate", position));
        }
        let (decoded, payload, algorithm, signature) = strict_item(item, position)?;
        let statement = &decoded.statement;
        let head_id = statement_head_id(statement, native_alg)
            .ok_or_else(|| strict_error("nativeHeadPayload", position))?;
        if statement.origin != note.origin || statement.note_body_digest != note_digest {
            return Err(strict_error("noteBinding", position));
        }
        let Some((pin_index, checkpoint_pin)) =
            required_pins.iter().enumerate().find(|(_, pin)| {
                statement.domain == pin.domain
                    && statement.log == pin.log
                    && statement.kind == checkpoint_kind_code(pin.kind)
            })
        else {
            return Err(strict_error("checkpointPin", position));
        };
        let pin = WitnessPin {
            operators: &operator_keys,
            roster_epoch: pins.roster.epoch,
            domain: checkpoint_pin.domain,
            log: checkpoint_pin.log,
            kind: checkpoint_kind_code(checkpoint_pin.kind),
            native_hash: native_alg.name(),
        };
        strict_witness::validate_unpinned(&decoded, &pin)
            .map_err(|_| strict_error("pin", position))?;
        match verifiers
            .strict_signatures
            .verify_strict_witness_signature(statement, payload, algorithm, signature)
        {
            Some(true) => {}
            Some(false) => return Err(strict_error("sig", position)),
            None => return Err(strict_error("sigAlg", position)),
        }
        let entry = by_head
            .entry(head_id)
            .or_insert_with(|| (pin_index, BTreeSet::new()));
        if entry.0 != pin_index {
            return Err(strict_error("checkpointPin", position));
        }
        if !entry.1.insert(statement.operator) {
            return Err(strict_error("duplicateOperator", position));
        }
    }

    let mut verified_heads = Vec::with_capacity(required_pins.len());
    for (required_index, _) in required_pins.iter().enumerate() {
        let mut matching = by_head
            .iter()
            .filter(|(_, (pin_index, _))| *pin_index == required_index);
        let Some((head, (_, operators))) = matching.next() else {
            return Err(WitnessQuorumError::StrictRequired("coverage"));
        };
        if matching.next().is_some() {
            return Err(WitnessQuorumError::StrictRequired("coverage"));
        }
        if u64::try_from(operators.len()).unwrap_or(u64::MAX) < pins.roster.q {
            return Err(WitnessQuorumError::StrictRequired("quorum"));
        }
        verified_heads.push(WitnessStrictHead {
            payload: head.clone(),
            operators: operators.clone(),
        });
    }
    if by_head.len() != verified_heads.len() {
        return Err(WitnessQuorumError::StrictRequired("coverage"));
    }

    let mut expected_head_ids = expected_heads.to_vec();
    expected_head_ids.sort();
    let mut verified_head_ids = verified_heads
        .iter()
        .map(|head| head.payload.clone())
        .collect::<Vec<_>>();
    verified_head_ids.sort();
    if expected_head_ids != verified_head_ids {
        return Err(WitnessQuorumError::StrictRequired("coverage"));
    }

    let mut claimed_heads = report.strict_heads.clone();
    claimed_heads.sort_by(|left, right| left.payload.cmp(&right.payload));
    verified_heads.sort_by(|left, right| left.payload.cmp(&right.payload));
    if claimed_heads != verified_heads {
        return Err(WitnessQuorumError::StrictRequired("reportHeads"));
    }
    Ok(())
}

pub(crate) fn verify_note_signers(
    pins: &WitnessQuorumPins,
    note: &ParsedPublicationNote,
    signed_note: &[u8],
    verifier: &dyn NoteSignatureVerifier,
) -> Result<BTreeSet<[u8; 16]>, WitnessQuorumError> {
    let Some(keys) = verifier.verify_note_signers(&note.note_text, signed_note) else {
        return Err(WitnessQuorumError::SignatureUnavailable);
    };
    let mut seen_keys = BTreeSet::new();
    for key in keys {
        if !seen_keys.insert(key.clone()) {
            return Err(WitnessQuorumError::InvalidNote("duplicateSignerKey"));
        }
        if key != pins.publisher_note_key
            && !pins
                .roster
                .operators
                .iter()
                .any(|operator| operator.note_keys.iter().any(|pinned| pinned == &key))
        {
            return Err(WitnessQuorumError::UnknownSigner);
        }
    }
    if !seen_keys.contains(&pins.publisher_note_key) {
        return Err(WitnessQuorumError::InvalidNote("publisher"));
    }
    let operators: BTreeSet<[u8; 16]> = pins
        .roster
        .operators
        .iter()
        .filter(|operator| operator.note_keys.iter().all(|key| seen_keys.contains(key)))
        .map(|operator| operator.id)
        .collect();
    if u64::try_from(operators.len()).unwrap_or(u64::MAX) < pins.roster.q {
        return Err(WitnessQuorumError::QuorumNotMet {
            required: pins.roster.q,
            seen: u64::try_from(operators.len()).unwrap_or(u64::MAX),
        });
    }
    Ok(operators)
}

fn statement_head_id(statement: &StrictWitnessV1, native_alg: HashAlg) -> Option<TypedId> {
    (statement.native_head_payload.0 == native_alg.name()
        && statement.native_head_payload.1.len() == native_alg.width())
    .then(|| TypedId {
        alg: native_alg,
        digest: statement.native_head_payload.1.clone(),
    })
}

fn checkpoint_kind_code(kind: CheckpointKind) -> u64 {
    match kind {
        CheckpointKind::Repo => 1,
        CheckpointKind::Identity => 2,
        CheckpointKind::AuthorityJournal => 3,
        CheckpointKind::Artifact => 4,
    }
}

fn kind_code(checkpoint: &CheckpointV2) -> u64 {
    checkpoint_kind_code(checkpoint.kind)
}

fn check_statement(
    statement: &StrictWitnessV1,
    target: &StrictTarget,
    note_digest: &[u8],
    note_origin: &[u8],
) -> Result<(), &'static str> {
    let checkpoint = &target.checkpoint;
    if statement.domain != checkpoint.domain {
        Err("domain")
    } else if statement.log != checkpoint.log {
        Err("log")
    } else if statement.kind != kind_code(checkpoint) {
        Err("kind")
    } else if statement.size != checkpoint.size {
        Err("size")
    } else if statement.native_root != checkpoint.native_root {
        Err("nativeRoot")
    } else if statement.cut_size != checkpoint.cut_size || statement.cut_root != checkpoint.cut_root
    {
        Err("cut")
    } else if statement.origin != checkpoint.origin || statement.origin != note_origin {
        Err("origin")
    } else if statement.publication_position != target.position {
        Err("publicationPosition")
    } else if statement.note_body_digest != note_digest {
        Err("noteBodyDigest")
    } else {
        Ok(())
    }
}

pub(crate) fn strict_bundle(items: &[&[u8]]) -> Result<Vec<u8>, WitnessQuorumError> {
    let mut out = Vec::new();
    out.extend_from_slice(b"pqvcs/witness-quorum/strict/v1\0");
    put_u64(&mut out, 1);
    pqvcs_server_foundation::rec_codec::put_n(&mut out, items.len())
        .map_err(WitnessQuorumError::StateCodec)?;
    for item in items {
        put_b(&mut out, item).map_err(WitnessQuorumError::StateCodec)?;
    }
    Ok(out)
}
