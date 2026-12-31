use pqvcs_server_error::error::StorageFailure;
use pqvcs_server_foundation::rec_codec::TypedId;
use pqvcs_server_identity::checkpoint_v2::{self, CheckpointPin, CheckpointV2};
use pqvcs_server_proofs_core::proof_preimage::NativeHasher;
use pqvcs_server_proofs_custody::floor_custody::FloorStorageFs;

use super::state_codec::{
    PairRef, Progress, PublicationHead, PublicationHeadRecovery, PublicationLeafRecovery,
    PublicationOutcome, PublicationRecoveryReport, PublicationRecoveryStatus, PublicationReport,
    PublicationReservationStage, PublicationReservedRecovery, Reservation, Stage, State,
    SubtreeNode, ValidatedPair,
};
use super::types::{
    alg, native, sha256, typed, typed_from_checkpoint, PublicationCadence, PublicationCause,
    PublicationPairError, PublicationPairInput, PublicationPaths, PublicationPins, LEAF_PREFIX,
    MAX_FRONTIER_HASHES, MAX_PUBLICATION_LEAF_BYTES, NODE_PREFIX,
};

/// Publisher for one isolated private authority-domain publication tree.
#[derive(Debug)]
pub struct PublicationPairPublisher<S> {
    pub(super) storage: S,
    pub(super) paths: PublicationPaths,
    pub(super) pins: PublicationPins,
    pub(super) cadence: PublicationCadence,
    pub(super) schedule_origin_ms: u64,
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
        self.ensure_pair_objects(&state, &validated)?;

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

    pub(super) fn initial_state(&self) -> Result<State, PublicationPairError> {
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

    pub(super) fn hash(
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

    pub(super) fn decode_and_hash(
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
    pub(super) fn validate_input(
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

    pub(super) fn check_progress(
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

    pub(super) fn leaf_hash(&self, payload: &[u8]) -> Vec<u8> {
        let mut preimage = Vec::with_capacity(payload.len().saturating_add(1));
        preimage.push(LEAF_PREFIX);
        preimage.extend_from_slice(payload);
        sha256(&preimage)
    }

    pub(super) fn node_hash(&self, left: &[u8], right: &[u8]) -> Vec<u8> {
        let mut preimage =
            Vec::with_capacity(left.len().saturating_add(right.len()).saturating_add(1));
        preimage.push(NODE_PREFIX);
        preimage.extend_from_slice(left);
        preimage.extend_from_slice(right);
        sha256(&preimage)
    }

    #[allow(clippy::arithmetic_side_effects)]
    pub(super) fn append_frontier(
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

    pub(super) fn frontier_root(
        &self,
        frontier: &[Vec<u8>],
    ) -> Result<Vec<u8>, PublicationPairError> {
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

    pub(super) fn build_head(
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
}
