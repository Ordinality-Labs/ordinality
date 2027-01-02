//! Bounded-memory parallel packfile pipeline.
//!
//! Pipeline stages:
//! 1. **Producer** (calling thread): calls `load_object` in caller order, validates
//!    length, assigns deterministic `(window_key, shard_id, shard_seq)`, and acquires
//!    an `InFlightBudget` permit (16 MiB cap).
//! 2. **Base compression workers** (`workers` threads): compress base payloads in
//!    parallel across all cores even when every object shares one `WindowKey`.
//! 3. **Delta shard workers** (`workers` threads when `format.delta_codec().is_some()`):
//!    own disjoint fixed `DeltaWindow` shards (4 shards x 4 MiB = 16 MiB max),
//!    reorder per-shard items by `shard_seq`, run delta candidate scoring, delta
//!    encoding, and delta compression, referencing bases by caller sequence index.
//! 4. **Ordered emitter thread**: reorders encoded entries by caller `seq`, resolves
//!    relative byte offsets from `entry_offsets[base_seq]`, computes CRC32C and
//!    pack SHA-384, and writes sequentially to disk.

use std::collections::BTreeMap;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex, PoisonError};

use super::super::window::{
    delta_shard_for_key, DeltaWindow, PayloadBytes, WindowKey, DELTA_SHARD_COUNT,
};
use super::{
    build_window_key, encode_base_only, encode_with_window, validate_raw_object, EncodedEntry,
    PackBuildOutput, PackEmitter, PackVersion, PreparedEntry, MAX_IN_FLIGHT_BYTES,
    MAX_PACK_WORKERS,
};
use pqvcs_kernel::error::KernelError;
use pqvcs_kernel::hash::ObjectId;

struct BudgetState {
    in_flight: usize,
    cancelled: bool,
}

pub(super) struct InFlightBudget {
    max_bytes: usize,
    state: Mutex<BudgetState>,
    changed: Condvar,
}

impl InFlightBudget {
    pub(super) fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            state: Mutex::new(BudgetState {
                in_flight: 0,
                cancelled: false,
            }),
            changed: Condvar::new(),
        }
    }

    pub(super) fn acquire(self: &Arc<Self>, bytes: usize) -> Option<BudgetPermit> {
        let charge = bytes.max(1);
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        while !guard.cancelled
            && guard.in_flight > 0
            && guard.in_flight.saturating_add(charge) > self.max_bytes
        {
            guard = self
                .changed
                .wait(guard)
                .unwrap_or_else(PoisonError::into_inner);
        }
        if guard.cancelled {
            return None;
        }
        guard.in_flight = guard.in_flight.saturating_add(charge);
        Some(BudgetPermit {
            budget: Arc::clone(self),
            bytes: charge,
        })
    }

    fn charge_additional(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.in_flight = guard.in_flight.saturating_add(bytes);
    }

    fn cancel(&self) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.cancelled = true;
        self.changed.notify_all();
    }

    fn release(&self, bytes: usize) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.in_flight = guard.in_flight.saturating_sub(bytes);
        self.changed.notify_all();
    }

    #[cfg(test)]
    pub(super) fn in_flight(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .in_flight
    }
}

pub(super) struct BudgetPermit {
    budget: Arc<InFlightBudget>,
    bytes: usize,
}

impl BudgetPermit {
    pub(super) fn charge_additional(&mut self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        self.budget.charge_additional(bytes);
        self.bytes = self.bytes.saturating_add(bytes);
    }
}

impl Drop for BudgetPermit {
    fn drop(&mut self) {
        self.budget.release(self.bytes);
    }
}

struct WorkItem {
    seq: usize,
    shard_target: Option<(usize, usize)>,
    id: ObjectId,
    raw: Vec<u8>,
    uncompressed_len: u32,
    window_key: Option<WindowKey>,
    permit: BudgetPermit,
}

struct BaseCompressedEntry {
    seq: usize,
    shard_id: usize,
    shard_seq: usize,
    id: ObjectId,
    raw: Vec<u8>,
    uncompressed_len: u32,
    compressed: Option<Vec<u8>>,
    window_key: Option<WindowKey>,
    permit: BudgetPermit,
}

impl BaseCompressedEntry {
    fn into_prepared(self) -> PreparedEntry {
        PreparedEntry {
            id: self.id,
            raw: PayloadBytes::Owned(self.raw),
            uncompressed_len: self.uncompressed_len,
            compressed: self.compressed,
            window_key: self.window_key,
            _permit: Some(self.permit),
        }
    }
}

struct ShardState {
    window: DeltaWindow,
    next_seq: usize,
    pending: BTreeMap<usize, BaseCompressedEntry>,
}

pub(super) fn build_pack_parallel<F>(
    mut emitter: PackEmitter,
    ids: &[ObjectId],
    load_object: &mut F,
    format: PackVersion,
    worker_count: usize,
) -> Result<PackBuildOutput, KernelError>
where
    F: FnMut(&ObjectId) -> Result<Vec<u8>, KernelError>,
{
    let workers = worker_count.clamp(1, MAX_PACK_WORKERS);
    let queue_cap = workers.saturating_mul(2).clamp(2, 8);
    let (work_tx, work_rx) = mpsc::sync_channel::<WorkItem>(queue_cap);
    let (emit_tx, emit_rx) = mpsc::sync_channel::<EncodedEntry>(queue_cap.saturating_mul(2));
    let shared_work_rx = Arc::new(Mutex::new(work_rx));
    let cancel = Arc::new(AtomicBool::new(false));
    let budget = Arc::new(InFlightBudget::new(MAX_IN_FLIGHT_BYTES));
    let base_seq_offset = emitter.entry_count();
    let target_end_seq = base_seq_offset.saturating_add(ids.len());
    let has_delta = format.delta_codec().is_some();

    let delta_shards = if has_delta {
        emitter.take_delta_shards()
    } else {
        Vec::new()
    };
    let shard_count = delta_shards.len();
    let delta_worker_count = if has_delta && shard_count > 0 {
        workers.min(shard_count)
    } else {
        0
    };

    let mut delta_txs: Vec<mpsc::SyncSender<BaseCompressedEntry>> =
        Vec::with_capacity(delta_worker_count);
    let mut delta_rxs: Vec<mpsc::Receiver<BaseCompressedEntry>> =
        Vec::with_capacity(delta_worker_count);
    for _ in 0..delta_worker_count {
        let (tx, rx) = mpsc::sync_channel::<BaseCompressedEntry>(queue_cap.saturating_mul(2));
        delta_txs.push(tx);
        delta_rxs.push(rx);
    }

    let mut worker_shards: Vec<Vec<(usize, DeltaWindow)>> =
        (0..delta_worker_count).map(|_| Vec::new()).collect();
    for (shard_id, window) in delta_shards.into_iter().enumerate() {
        let owner = shard_id.checked_rem(delta_worker_count).unwrap_or(0);
        if let Some(bucket) = worker_shards.get_mut(owner) {
            bucket.push((shard_id, window));
        }
    }

    std::thread::scope(|scope| {
        // Stage 2: Parallel worker threads performing base compression.
        for _ in 0..workers {
            let rx = Arc::clone(&shared_work_rx);
            let delta_senders = delta_txs.clone();
            let direct_emit_tx = emit_tx.clone();
            let cancel_w = Arc::clone(&cancel);
            scope.spawn(move || loop {
                if cancel_w.load(Ordering::Acquire) {
                    break;
                }
                let next_item = {
                    let guard = rx.lock().unwrap_or_else(PoisonError::into_inner);
                    guard.recv()
                };
                let Ok(mut item) = next_item else {
                    break;
                };
                if cancel_w.load(Ordering::Acquire) {
                    break;
                }
                let compressed = format
                    .compress_base(&item.raw)
                    .filter(|c| c.len() < item.raw.len());
                if let Some(ref buf) = compressed {
                    item.permit.charge_additional(buf.len());
                }

                if let Some((shard_id, shard_seq)) = item.shard_target {
                    let owner = shard_id.checked_rem(delta_senders.len()).unwrap_or(0);
                    let entry = BaseCompressedEntry {
                        seq: item.seq,
                        shard_id,
                        shard_seq,
                        id: item.id,
                        raw: item.raw,
                        uncompressed_len: item.uncompressed_len,
                        compressed,
                        window_key: item.window_key,
                        permit: item.permit,
                    };
                    let Some(tx) = delta_senders.get(owner) else {
                        break;
                    };
                    if tx.send(entry).is_err() {
                        break;
                    }
                } else {
                    let encoded = encode_base_only(
                        item.seq,
                        PreparedEntry {
                            id: item.id,
                            raw: PayloadBytes::Owned(item.raw),
                            uncompressed_len: item.uncompressed_len,
                            compressed,
                            window_key: None,
                            _permit: Some(item.permit),
                        },
                        format,
                        None,
                    );
                    if direct_emit_tx.send(encoded).is_err() {
                        break;
                    }
                }
            });
        }
        // Drop main-thread clones so delta channels close once Stage 2 workers exit.
        drop(delta_txs);

        // Stage 3: Partitioned delta workers owning disjoint deterministic `WindowKey` shards.
        for (rx, assigned) in delta_rxs.into_iter().zip(worker_shards) {
            let tx = emit_tx.clone();
            let cancel_d = Arc::clone(&cancel);
            scope.spawn(move || {
                let mut states: BTreeMap<usize, ShardState> = BTreeMap::new();
                for (shard_id, window) in assigned {
                    states.insert(
                        shard_id,
                        ShardState {
                            window,
                            next_seq: 0,
                            pending: BTreeMap::new(),
                        },
                    );
                }

                while let Ok(entry) = rx.recv() {
                    if cancel_d.load(Ordering::Acquire) {
                        break;
                    }
                    let Some(state) = states.get_mut(&entry.shard_id) else {
                        break;
                    };
                    state.pending.insert(entry.shard_seq, entry);
                    while let Some(ready) = state.pending.remove(&state.next_seq) {
                        if cancel_d.load(Ordering::Acquire) {
                            return;
                        }
                        state.next_seq = state.next_seq.saturating_add(1);
                        let seq = ready.seq;
                        let encoded = encode_with_window(
                            &mut state.window,
                            ready.into_prepared(),
                            seq,
                            format,
                            None,
                        );
                        if tx.send(encoded).is_err() {
                            return;
                        }
                    }
                }
            });
        }
        // Drop main-thread clone so `emit_rx` closes once all Stage 2 & Stage 3 workers exit.
        drop(emit_tx);

        // Stage 4: Ordered emitter thread resolving delta offsets, checksums, and sequential I/O.
        let cancel_e = Arc::clone(&cancel);
        let budget_e = Arc::clone(&budget);
        let emitter_handle = scope.spawn(move || -> Result<PackBuildOutput, KernelError> {
            let mut pending: BTreeMap<usize, EncodedEntry> = BTreeMap::new();
            let mut expected_seq = base_seq_offset;

            while let Ok(item) = emit_rx.recv() {
                if cancel_e.load(Ordering::Acquire) {
                    break;
                }
                pending.insert(item.seq, item);
                while let Some(ready) = pending.remove(&expected_seq) {
                    if let Err(e) = emitter.emit_encoded(ready, None) {
                        cancel_e.store(true, Ordering::Release);
                        budget_e.cancel();
                        drop(pending);
                        drop(emit_rx);
                        return Err(e);
                    }
                    expected_seq = expected_seq.saturating_add(1);
                }
            }

            if cancel_e.load(Ordering::Acquire) {
                return Err(
                    io::Error::new(io::ErrorKind::Interrupted, "pack build cancelled").into(),
                );
            }
            if expected_seq != target_end_seq {
                return Err(super::invalid_data(
                    "pack pipeline terminated before emitting all objects",
                )
                .into());
            }
            emitter.finish()
        });

        // Stage 1: Producer on calling thread preserving `FnMut` `load_object` in caller order.
        let mut next_shard_seq = [0usize; DELTA_SHARD_COUNT];
        let mut producer_err: Option<KernelError> = None;
        for (idx, id) in ids.iter().enumerate() {
            if cancel.load(Ordering::Acquire) {
                break;
            }
            let raw = match load_object(id) {
                Ok(bytes) => bytes,
                Err(e) => {
                    producer_err = Some(e);
                    cancel.store(true, Ordering::Release);
                    budget.cancel();
                    break;
                }
            };
            let uncompressed_len = match validate_raw_object(&raw) {
                Ok(len) => len,
                Err(e) => {
                    producer_err = Some(e);
                    cancel.store(true, Ordering::Release);
                    budget.cancel();
                    break;
                }
            };
            let Some(permit) = budget.acquire(raw.len()) else {
                break;
            };
            let window_key = build_window_key(&raw, format);
            let shard_target = if has_delta && shard_count > 0 {
                window_key.as_ref().map(|key| {
                    let shard_id = delta_shard_for_key(key, shard_count);
                    let shard_seq = next_shard_seq
                        .get_mut(shard_id)
                        .map(|slot| {
                            let current = *slot;
                            *slot = slot.saturating_add(1);
                            current
                        })
                        .unwrap_or(0);
                    (shard_id, shard_seq)
                })
            } else {
                None
            };
            let item = WorkItem {
                seq: base_seq_offset.saturating_add(idx),
                shard_target,
                id: id.clone(),
                raw,
                uncompressed_len,
                window_key,
                permit,
            };
            if work_tx.send(item).is_err() {
                break;
            }
        }
        // Close work channel so Stage 2, Stage 3, and Stage 4 drain and exit cleanly.
        drop(work_tx);

        let emitter_res = match emitter_handle.join() {
            Ok(res) => res,
            Err(_) => Err(io::Error::other("pack emitter thread failed").into()),
        };

        if let Some(err) = producer_err {
            Err(err)
        } else {
            emitter_res
        }
    })
}
