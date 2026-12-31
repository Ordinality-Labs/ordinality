use std::collections::BTreeSet;

use pqvcs_server_error::error::{BackendError, BackendErrorKind, StorageFailure};
use pqvcs_server_foundation::rec_codec::TypedId;
use pqvcs_server_foundation::storage::{
    BoundedReadError, PublishMode, PublishReceipt, StorageFs, StoragePath,
};
use pqvcs_server_proofs_core::proof_preimage::NativeHasher;
use pqvcs_server_proofs_custody::floor_custody::FloorStorageFs;

use super::publisher::PublicationPairPublisher;
use super::state_codec::{
    Progress, PublicationClockPins, PublicationHead, PublicationHeadRecovery,
    PublicationLeafRecovery, Stage, State, SubtreeNode, ValidatedPair,
};
use super::types::{
    typed_from_checkpoint, PublicationPairError, MAX_PUBLICATION_HEAD_BYTES,
    MAX_PUBLICATION_LEAF_BYTES, MAX_PUBLICATION_STATE_BYTES,
};

impl<S: FloorStorageFs> PublicationPairPublisher<S> {
    pub(super) fn complete_state(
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

    pub(super) fn preflight_completed_head(
        &mut self,
        state: &State,
    ) -> Result<(), PublicationPairError> {
        let head_path = self.paths.head().clone();
        let existing = self.read_object(&head_path, MAX_PUBLICATION_HEAD_BYTES)?;
        match (state.completed_head.as_deref(), existing.as_deref()) {
            (None, None) => Ok(()),
            (Some(expected), Some(actual)) if expected == actual => Ok(()),
            _ => Err(PublicationPairError::ForkHaltConflictingHead),
        }
    }

    pub(super) fn preflight_leaf(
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

    pub(super) fn clock_pins(
        &self,
        state: &State,
    ) -> Result<PublicationClockPins, PublicationPairError> {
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

    pub(super) fn inspect_head_recovery(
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

    pub(super) fn inspect_reserved_leaf(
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

    pub(super) fn read_object(
        &mut self,
        path: &StoragePath,
        limit: usize,
    ) -> Result<Option<Vec<u8>>, PublicationPairError> {
        read_object_with_mode(&mut self.storage, path, limit, false)
            .map_err(PublicationPairError::Storage)
    }

    pub(super) fn read_state(&mut self) -> Result<Option<State>, PublicationPairError> {
        let state_path = self.paths.state().clone();
        let Some(bytes) = self.read_object(&state_path, MAX_PUBLICATION_STATE_BYTES)? else {
            return Ok(None);
        };
        let state = State::decode(&bytes, &self.pins)?;
        state.validate_invariants()?;
        Ok(Some(state))
    }

    pub(super) fn write_state(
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

    pub(super) fn pair_subtree_nodes(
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

    pub(super) fn ensure_pair_objects(
        &mut self,
        state: &State,
        validated: &ValidatedPair,
    ) -> Result<(), PublicationPairError> {
        let nodes = self.pair_subtree_nodes(state, validated)?;
        let (ap, dp) = (
            validated.pair.anchor_position,
            validated.pair.dependent_position,
        );
        let mut items = Vec::with_capacity(nodes.len().saturating_add(2));
        items.push((self.paths.leaf_path(ap)?, &*validated.anchor_payload, ap));
        items.push((self.paths.leaf_path(dp)?, &*validated.dependent_payload, dp));
        for n in &nodes {
            let p = self.paths.subtree_path(n.start, n.width)?;
            items.push((p, n.hash.as_slice(), n.start));
        }
        let batch: Vec<_> = items.iter().map(|(p, b, _)| (p, *b)).collect();
        let outcomes = self
            .storage
            .create_exclusive_batch(&batch)
            .map_err(PublicationPairError::Storage)?;
        if outcomes.len() != batch.len() {
            let err = BackendError::new(BackendErrorKind::ProtocolViolation);
            return Err(PublicationPairError::Storage(StorageFailure::Backend(err)));
        }
        let mut parents = BTreeSet::new();
        for (path, expected, position) in &items {
            let limit = expected.len().saturating_add(1);
            let actual = read_object_probe(&mut self.storage, path, limit)
                .map_err(PublicationPairError::Storage)?
                .ok_or(PublicationPairError::Storage(StorageFailure::Corrupted))?;
            if actual != *expected {
                return Err(PublicationPairError::ForkHaltOccupiedLeaf {
                    position: *position,
                });
            }
            parents.insert(path.parent());
        }
        let sync_paths: Vec<_> = parents.iter().collect();
        self.storage
            .sync_dirs(&sync_paths)
            .map_err(PublicationPairError::Storage)
    }

    pub(super) fn ensure_advertised_head(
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

    pub(super) fn verify_exact_object(
        &mut self,
        path: &StoragePath,
        bytes: &[u8],
    ) -> Result<(), PublicationPairError> {
        if self
            .read_object(path, bytes.len().saturating_add(1))?
            .as_deref()
            == Some(bytes)
        {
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

fn read_object_probe<S: StorageFs>(
    s: &mut S,
    p: &StoragePath,
    limit: usize,
) -> Result<Option<Vec<u8>>, StorageFailure> {
    read_object_with_mode(s, p, limit, true)
}

fn read_object_with_mode<S: StorageFs>(
    storage: &mut S,
    path: &StoragePath,
    limit: usize,
    stop_at_limit: bool,
) -> Result<Option<Vec<u8>>, StorageFailure> {
    match storage.read_object_bounded(path, 0, limit, stop_at_limit) {
        Ok(bytes) => Ok(Some(bytes)),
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
