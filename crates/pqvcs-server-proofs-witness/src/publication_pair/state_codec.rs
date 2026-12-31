use pqvcs_server_foundation::rec_codec::{
    put_b, put_id, put_n, put_u64, Reader, RecordError, TypedId,
};
use pqvcs_server_foundation::storage::PublishReceipt;
use pqvcs_server_identity::checkpoint_v2::CheckpointV2;
use pqvcs_server_ops_core::envelope_v2::NativeHash;

use super::types::{
    alg, valid_frontier, PublicationPairError, PublicationPins, HEAD_TAG, MAX_FRONTIER_HASHES,
    MAX_PUBLICATION_HEAD_BYTES, MAX_PUBLICATION_STATE_BYTES, STATE_TAG,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Progress {
    pub(super) size: u64,
    pub(super) root: TypedId,
    pub(super) cut_size: u64,
    pub(super) cut_root: TypedId,
    pub(super) serial: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct PairRef {
    pub(super) anchor_position: u64,
    pub(super) anchor_id: TypedId,
    pub(super) dependent_position: u64,
    pub(super) dependent_id: TypedId,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Stage {
    Appending,
    ReadyToAdvertise,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Reservation {
    pub(super) stage: Stage,
    pub(super) pair: PairRef,
    pub(super) ready_head: Vec<u8>,
    pub(super) next_idle_tick_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct State {
    pub(super) next_idle_tick_ms: u64,
    pub(super) coverage_ms: u64,
    pub(super) tree_size: u64,
    pub(super) tree_root: Vec<u8>,
    pub(super) frontier: Vec<Vec<u8>>,
    pub(super) completed_head: Option<Vec<u8>>,
    pub(super) anchor_progress: Option<Progress>,
    pub(super) dependent_progress: Option<Progress>,
    pub(super) last_pair: Option<PairRef>,
    pub(super) reservation: Option<Reservation>,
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
    pub(super) fn encode(&self, pins: &PublicationPins) -> Result<Vec<u8>, RecordError> {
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

    pub(super) fn decode(
        bytes: &[u8],
        pins: &PublicationPins,
    ) -> Result<Self, PublicationPairError> {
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

    pub(super) fn validate_invariants(&self) -> Result<(), PublicationPairError> {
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
pub(super) struct SubtreeNode {
    pub(super) start: u64,
    pub(super) width: u64,
    pub(super) hash: Vec<u8>,
}

#[derive(Debug, Clone)]
pub(super) struct ValidatedPair {
    pub(super) anchor: CheckpointV2,
    pub(super) dependent: CheckpointV2,
    pub(super) anchor_payload: Vec<u8>,
    pub(super) dependent_payload: Vec<u8>,
    pub(super) pair: PairRef,
    pub(super) checkpoint_ms: u64,
    pub(super) covered_through_ms: u64,
}
