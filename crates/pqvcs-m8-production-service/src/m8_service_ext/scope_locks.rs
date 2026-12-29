//! Per-scope mutation lock and coordinate table for [`crate::ProductionMutationGate`].

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};

use pqvcs_hosted_net::TransportError;
use pqvcs_hosted_store::transaction::{
    FencedTransactionStore, TransactionCoordinator, TransactionCoverage, TransactionFailure,
};

use crate::MUTATION_GATE_SUBJECT;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct DurableCoordinates {
    pub(crate) revision: u64,
    pub(crate) fence: u64,
}

pub(crate) fn map_tx_failure(error: TransactionFailure) -> TransportError {
    let code = match error {
        TransactionFailure::Indeterminate => "ERR_M8_CUSTODY_INDETERMINATE",
        TransactionFailure::Conflict(_) => "ERR_M8_TX_CONFLICT",
        TransactionFailure::QuotaExceeded => "ERR_M8_TX_QUOTA",
        TransactionFailure::InvalidInput(_) => "ERR_M8_TX_INPUT",
        TransactionFailure::Unavailable => "ERR_M8_TX_UNAVAILABLE",
        TransactionFailure::Corrupted => "ERR_M8_TX_CORRUPTED",
    };
    TransportError::Rejected(format!("{code}: {error}"))
}

/// Per-scope serialization and durable coordinate tracking for mutations that
/// pass through `ProductionMutationGate::commit_lifecycle_mutation_boundaries`.
///
/// The primary scope (`primary_scope_digest`) continues to use the canonical
/// `MUTATION_GATE_SUBJECT` and `primary_coordinates` so existing single-scope
/// state and tests remain byte-for-byte compatible. Distinct tenant scopes
/// derive independent subjects (`MUTATION_GATE_SUBJECT || ':' || scope_digest`)
/// and acquire independent per-scope mutexes so cross-scope mutations execute
/// concurrently without blocking on a process-wide coordinator lock.
pub(crate) struct ScopeGateState {
    primary_scope_digest: [u8; 48],
    locks: Mutex<BTreeMap<[u8; 48], Arc<Mutex<()>>>>,
    extra_coordinates: Mutex<BTreeMap<[u8; 48], DurableCoordinates>>,
}

impl ScopeGateState {
    pub(crate) fn new(primary_scope_digest: [u8; 48]) -> Self {
        Self {
            primary_scope_digest,
            locks: Mutex::new(BTreeMap::new()),
            extra_coordinates: Mutex::new(BTreeMap::new()),
        }
    }

    pub(crate) fn subject_for(&self, scope_digest: [u8; 48]) -> Vec<u8> {
        if scope_digest == self.primary_scope_digest {
            return MUTATION_GATE_SUBJECT.to_vec();
        }
        let mut subject = Vec::with_capacity(MUTATION_GATE_SUBJECT.len() + 1 + 48);
        subject.extend_from_slice(MUTATION_GATE_SUBJECT);
        subject.push(b':');
        subject.extend_from_slice(&scope_digest);
        subject
    }

    pub(crate) fn lock_scope(
        &self,
        scope_digest: [u8; 48],
    ) -> Result<Arc<Mutex<()>>, TransportError> {
        let mut map = self
            .locks
            .lock()
            .map_err(|_| TransportError::Rejected("scope lock table poisoned".to_owned()))?;
        Ok(Arc::clone(
            map.entry(scope_digest)
                .or_insert_with(|| Arc::new(Mutex::new(()))),
        ))
    }

    pub(crate) fn read_coordinates_for_coordinator<St, Cv>(
        &self,
        scope_digest: [u8; 48],
        primary_coordinates: &Mutex<DurableCoordinates>,
        coordinator: &TransactionCoordinator<St, Cv>,
        subject: &[u8],
    ) -> Result<DurableCoordinates, TransportError>
    where
        St: FencedTransactionStore,
        Cv: TransactionCoverage,
    {
        self.read_coordinates(scope_digest, primary_coordinates, || {
            coordinator
                .load_subject_coordinates(subject)
                .map_err(map_tx_failure)
                .map(|opt| opt.map(|(rev, fence)| (rev, fence.get())))
        })
    }

    pub(crate) fn read_coordinates<F>(
        &self,
        scope_digest: [u8; 48],
        primary_coordinates: &Mutex<DurableCoordinates>,
        load_from_store: F,
    ) -> Result<DurableCoordinates, TransportError>
    where
        F: FnOnce() -> Result<Option<(u64, u64)>, TransportError>,
    {
        if scope_digest == self.primary_scope_digest {
            return Ok(*primary_coordinates.lock().map_err(|_| {
                TransportError::Rejected("mutation coordinates lock poisoned".to_owned())
            })?);
        }
        {
            let map = self.extra_coordinates.lock().map_err(|_| {
                TransportError::Rejected("mutation coordinates lock poisoned".to_owned())
            })?;
            if let Some(coords) = map.get(&scope_digest).copied() {
                return Ok(coords);
            }
        }
        let loaded = load_from_store()?
            .map(|(revision, fence)| DurableCoordinates { revision, fence })
            .unwrap_or_default();
        let mut map = self.extra_coordinates.lock().map_err(|_| {
            TransportError::Rejected("mutation coordinates lock poisoned".to_owned())
        })?;
        Ok(*map.entry(scope_digest).or_insert(loaded))
    }

    pub(crate) fn record_receipt(
        &self,
        scope_digest: [u8; 48],
        primary_coordinates: &Mutex<DurableCoordinates>,
        receipt: &pqvcs_hosted_store::transaction::FencedCommitReceipt,
        force_replace: bool,
    ) -> Result<(), TransportError> {
        self.update_coordinates(
            scope_digest,
            primary_coordinates,
            receipt.revision,
            receipt.fence.get(),
            force_replace,
        )
    }

    pub(crate) fn update_coordinates(
        &self,
        scope_digest: [u8; 48],
        primary_coordinates: &Mutex<DurableCoordinates>,
        revision: u64,
        fence: u64,
        force_replace: bool,
    ) -> Result<(), TransportError> {
        let apply = |coords: &mut DurableCoordinates| {
            if force_replace || revision > coords.revision {
                coords.revision = revision;
                coords.fence = fence;
            } else if revision == coords.revision {
                coords.fence = coords.fence.max(fence);
            }
        };
        if scope_digest == self.primary_scope_digest {
            let mut coords: MutexGuard<'_, DurableCoordinates> =
                primary_coordinates.lock().map_err(|_| {
                    TransportError::Rejected("mutation coordinates lock poisoned".to_owned())
                })?;
            apply(&mut coords);
            return Ok(());
        }
        let mut map = self.extra_coordinates.lock().map_err(|_| {
            TransportError::Rejected("mutation coordinates lock poisoned".to_owned())
        })?;
        let coords = map.entry(scope_digest).or_default();
        apply(coords);
        Ok(())
    }
}
