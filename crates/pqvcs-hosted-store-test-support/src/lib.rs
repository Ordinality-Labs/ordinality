//! `pqvcs-hosted-store-test-support`: dev-only in-memory [`HostedStateStore`]
//! test double shared across `pqvcs-hosted-service` and
//! `pqvcs-m8-production-service` test suites.
//!
//! This crate is never a normal or build dependency of any workspace crate.

#![forbid(unsafe_code)]
#![allow(
    dead_code,
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

#[cfg(not(debug_assertions))]
compile_error!(
    "pqvcs-hosted-store-test-support is dev-only and must never be compiled into a release build"
);

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};

use pqvcs_hosted_store::{
    HostedStateStore, JournalEntry, JournalSnapshot, PendingResolution, StateCommit, StateSnapshot,
    MAX_RECORD_BYTES,
};
use pqvcs_server_error::{BackendError, BackendErrorKind, StorageFailure};
use pqvcs_server_foundation::storage::FenceToken;

/// Key for durable pending-operation records: `(operation, request_id)`.
pub type PendingKey = (Vec<u8>, Vec<u8>);

/// Stored state for a reserved or completed pending operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingRecord {
    pub subject: Vec<u8>,
    pub request_digest: [u8; 48],
    pub result: Option<Vec<u8>>,
}

/// Returns a [`StorageFailure::Backend`] with [`BackendErrorKind::Unavailable`].
pub fn unavailable_error() -> StorageFailure {
    StorageFailure::Backend(BackendError::new(BackendErrorKind::Unavailable))
}

/// Fault-injection mode for a [`HostedStateStore`] operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FailureMode {
    /// Fail every invocation with the given [`StorageFailure`].
    Always(StorageFailure),
    /// Fail the next invocation once with the given [`StorageFailure`], then clear.
    Once(StorageFailure),
    /// Fail the next `commit` invocation once with a synthetic
    /// [`StorageFailure::GenerationMismatch`] whose `actual` is
    /// `expected.saturating_add(1)`.
    OnceGenerationMismatch,
}

impl FailureMode {
    fn take_or_clone(
        slot: &mut Option<Self>,
        expected_revision: Option<u64>,
    ) -> Option<StorageFailure> {
        match slot {
            None => None,
            Some(Self::Always(err)) => Some(*err),
            Some(Self::Once(_)) => match slot.take() {
                Some(Self::Once(err)) => Some(err),
                _ => None,
            },
            Some(Self::OnceGenerationMismatch) => {
                let _ = slot.take();
                let expected = expected_revision.unwrap_or(0);
                Some(StorageFailure::GenerationMismatch {
                    expected,
                    actual: expected.saturating_add(1),
                })
            }
        }
    }
}

/// Configuration for [`InMemoryHostedStateStore`].
#[derive(Debug, Clone, Default)]
pub struct InMemoryStoreConfig {
    /// When `true`, all subjects map to a single shared key (`b""`), matching
    /// single-subject stores that ignore the `subject` parameter.
    pub single_subject: bool,
    /// When `true`, `commit` and `append_journal` reject empty records or
    /// records exceeding [`MAX_RECORD_BYTES`] with [`StorageFailure::BoundsExceeded`].
    pub validate_record_bounds: bool,
    /// When `true`, `commit` and `append_journal` record `(subject, audit)`
    /// payloads in the in-memory audit log.
    pub record_audits: bool,
    /// When `true`, `reserve_pending` and `complete_pending` return `Ok(())`
    /// without storing state and `resolve` returns [`PendingResolution::Absent`].
    pub pending_noop: bool,
    /// Optional injected failure for `load`.
    pub load_failure: Option<FailureMode>,
    /// Optional injected failure for `commit`.
    pub commit_failure: Option<FailureMode>,
    /// Optional injected failure for `load_journal` / `load_journal_from`.
    pub load_journal_failure: Option<FailureMode>,
    /// Optional injected failure for `append_journal`.
    pub append_journal_failure: Option<FailureMode>,
    /// Optional injected failure for `reserve_pending`.
    pub reserve_pending_failure: Option<FailureMode>,
    /// Optional injected failure for `complete_pending`.
    pub complete_pending_failure: Option<FailureMode>,
    /// Optional injected failure for `resolve`.
    pub resolve_failure: Option<FailureMode>,
}

impl InMemoryStoreConfig {
    pub fn with_single_subject(mut self, enabled: bool) -> Self {
        self.single_subject = enabled;
        self
    }

    pub fn with_record_bounds_validation(mut self, enabled: bool) -> Self {
        self.validate_record_bounds = enabled;
        self
    }

    pub fn with_audit_recording(mut self, enabled: bool) -> Self {
        self.record_audits = enabled;
        self
    }

    pub fn with_pending_noop(mut self, enabled: bool) -> Self {
        self.pending_noop = enabled;
        self
    }

    pub fn with_load_failure(mut self, mode: FailureMode) -> Self {
        self.load_failure = Some(mode);
        self
    }

    pub fn with_commit_failure(mut self, mode: FailureMode) -> Self {
        self.commit_failure = Some(mode);
        self
    }

    pub fn with_load_journal_failure(mut self, mode: FailureMode) -> Self {
        self.load_journal_failure = Some(mode);
        self
    }

    pub fn with_append_journal_failure(mut self, mode: FailureMode) -> Self {
        self.append_journal_failure = Some(mode);
        self
    }

    pub fn with_reserve_pending_failure(mut self, mode: FailureMode) -> Self {
        self.reserve_pending_failure = Some(mode);
        self
    }

    pub fn with_complete_pending_failure(mut self, mode: FailureMode) -> Self {
        self.complete_pending_failure = Some(mode);
        self
    }

    pub fn with_resolve_failure(mut self, mode: FailureMode) -> Self {
        self.resolve_failure = Some(mode);
        self
    }
}

#[derive(Debug, Clone, Default)]
struct InMemoryStoreState {
    config: InMemoryStoreConfig,
    states: BTreeMap<Vec<u8>, StateSnapshot>,
    journals: BTreeMap<Vec<u8>, BTreeMap<u64, Vec<u8>>>,
    pending: BTreeMap<PendingKey, PendingRecord>,
    audits: Vec<(Vec<u8>, Vec<u8>)>,
    commit_calls: usize,
    load_calls: BTreeMap<Vec<u8>, usize>,
    load_journal_calls: usize,
    load_journal_from_calls: Vec<(u64, usize)>,
    append_sizes: Vec<(usize, usize)>,
}

impl InMemoryStoreState {
    fn subject_key<'a>(&self, subject: &'a [u8]) -> &'a [u8] {
        if self.config.single_subject {
            b""
        } else {
            subject
        }
    }
}

/// Thread-safe in-memory [`HostedStateStore`] test double backed by
/// `Arc<Mutex<...>>`.
///
/// Cloning [`InMemoryHostedStateStore`] returns a handle to the same underlying
/// state. Use [`InMemoryHostedStateStore::deep_clone`] when an independent
/// snapshot copy is required.
#[derive(Debug, Clone, Default)]
pub struct InMemoryHostedStateStore {
    inner: Arc<Mutex<InMemoryStoreState>>,
}

impl InMemoryHostedStateStore {
    /// Creates a new store with default configuration (multi-subject, no fault
    /// injection, no record bounds enforcement).
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a new store with the supplied [`InMemoryStoreConfig`].
    pub fn with_config(config: InMemoryStoreConfig) -> Self {
        Self {
            inner: Arc::new(Mutex::new(InMemoryStoreState {
                config,
                ..InMemoryStoreState::default()
            })),
        }
    }

    fn lock(&self) -> Result<MutexGuard<'_, InMemoryStoreState>, StorageFailure> {
        self.inner.lock().map_err(|_| unavailable_error())
    }

    /// Returns an independent copy of the store's current state and configuration.
    pub fn deep_clone(&self) -> Self {
        let cloned = self.inner.lock().unwrap().clone();
        Self {
            inner: Arc::new(Mutex::new(cloned)),
        }
    }

    /// Returns the stored [`StateSnapshot`] for `subject`, if present.
    pub fn state(&self, subject: &[u8]) -> Option<StateSnapshot> {
        let guard = self.inner.lock().unwrap();
        let key = guard.subject_key(subject);
        guard.states.get(key).cloned()
    }

    /// Replaces or removes the [`StateSnapshot`] for `subject`.
    pub fn set_state(&self, subject: &[u8], snapshot: Option<StateSnapshot>) {
        let mut guard = self.inner.lock().unwrap();
        let key = guard.subject_key(subject).to_vec();
        match snapshot {
            Some(snap) => {
                guard.states.insert(key, snap);
            }
            None => {
                guard.states.remove(&key);
            }
        }
    }

    /// Mutates the [`StateSnapshot`] for `subject` in place, if present.
    pub fn update_state(&self, subject: &[u8], f: impl FnOnce(&mut StateSnapshot)) {
        let mut guard = self.inner.lock().unwrap();
        let key = guard.subject_key(subject).to_vec();
        if let Some(snap) = guard.states.get_mut(&key) {
            f(snap);
        }
    }

    /// Returns all journal entries for `subject` in ascending sequence order.
    pub fn journal_entries(&self, subject: &[u8]) -> Vec<JournalEntry> {
        let guard = self.inner.lock().unwrap();
        let key = guard.subject_key(subject);
        guard
            .journals
            .get(key)
            .map(|entries| {
                entries
                    .iter()
                    .map(|(sequence, payload)| JournalEntry {
                        sequence: *sequence,
                        payload: payload.clone(),
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Inserts or replaces a single journal entry for `subject` at `sequence`.
    pub fn insert_journal_entry(&self, subject: &[u8], sequence: u64, payload: Vec<u8>) {
        let mut guard = self.inner.lock().unwrap();
        let key = guard.subject_key(subject).to_vec();
        guard
            .journals
            .entry(key)
            .or_default()
            .insert(sequence, payload);
    }

    /// Removes all journal entries for `subject`.
    pub fn clear_journal(&self, subject: &[u8]) {
        let mut guard = self.inner.lock().unwrap();
        let key = guard.subject_key(subject).to_vec();
        guard.journals.remove(&key);
    }

    /// Returns a cloned map of all pending operation records.
    pub fn pending_entries(&self) -> BTreeMap<PendingKey, PendingRecord> {
        self.inner.lock().unwrap().pending.clone()
    }

    /// Replaces the entire pending operation map.
    pub fn set_pending_entries(&self, pending: BTreeMap<PendingKey, PendingRecord>) {
        self.inner.lock().unwrap().pending = pending;
    }

    /// Returns all recorded `(subject, audit_payload)` pairs.
    pub fn audits(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        self.inner.lock().unwrap().audits.clone()
    }

    /// Returns all recorded audit payloads regardless of subject.
    pub fn all_audit_payloads(&self) -> Vec<Vec<u8>> {
        self.inner
            .lock()
            .unwrap()
            .audits
            .iter()
            .map(|(_, payload)| payload.clone())
            .collect()
    }

    /// Returns all recorded audit payloads matching `subject`.
    pub fn audit_payloads(&self, subject: &[u8]) -> Vec<Vec<u8>> {
        let guard = self.inner.lock().unwrap();
        guard
            .audits
            .iter()
            .filter(|(sub, _)| sub.as_slice() == subject)
            .map(|(_, payload)| payload.clone())
            .collect()
    }

    /// Appends an audit payload directly to the in-memory audit log.
    pub fn push_audit(&self, subject: &[u8], payload: Vec<u8>) {
        self.inner
            .lock()
            .unwrap()
            .audits
            .push((subject.to_vec(), payload));
    }

    /// Replaces all recorded audit entries.
    pub fn replace_audits(&self, audits: Vec<(Vec<u8>, Vec<u8>)>) {
        self.inner.lock().unwrap().audits = audits;
    }

    /// Returns the number of `commit` calls observed.
    pub fn commit_calls(&self) -> usize {
        self.inner.lock().unwrap().commit_calls
    }

    /// Returns the number of `load` calls observed for `subject`.
    pub fn load_calls(&self, subject: &[u8]) -> usize {
        self.inner
            .lock()
            .unwrap()
            .load_calls
            .get(subject)
            .copied()
            .unwrap_or(0)
    }

    /// Returns the number of `load_journal` / `load_journal_from` calls observed.
    pub fn load_journal_calls(&self) -> usize {
        self.inner.lock().unwrap().load_journal_calls
    }

    /// Returns `(min_sequence, returned_entry_count)` recorded for each
    /// `load_journal` / `load_journal_from` call.
    pub fn load_journal_from_calls(&self) -> Vec<(u64, usize)> {
        self.inner.lock().unwrap().load_journal_from_calls.clone()
    }

    /// Returns `(head_len, event_len)` recorded for each successful
    /// `append_journal` call.
    pub fn append_sizes(&self) -> Vec<(usize, usize)> {
        self.inner.lock().unwrap().append_sizes.clone()
    }

    /// Configures or clears an injected failure on `commit`.
    pub fn set_commit_failure(&self, failure: Option<FailureMode>) {
        self.inner.lock().unwrap().config.commit_failure = failure;
    }

    /// Injects a one-shot [`StorageFailure::GenerationMismatch`] on the next `commit`.
    pub fn fail_next_commit_generation_mismatch(&self) {
        self.set_commit_failure(Some(FailureMode::OnceGenerationMismatch));
    }

    /// Configures or clears an injected failure on `complete_pending`.
    pub fn set_complete_pending_failure(&self, failure: Option<FailureMode>) {
        self.inner.lock().unwrap().config.complete_pending_failure = failure;
    }

    /// Injects a one-shot error on the next `complete_pending` call.
    pub fn fail_next_complete_pending(&self, err: StorageFailure) {
        self.set_complete_pending_failure(Some(FailureMode::Once(err)));
    }
}

fn check_record_bounds(bytes: &[u8]) -> Result<(), StorageFailure> {
    if bytes.is_empty() || bytes.len() > MAX_RECORD_BYTES {
        return Err(StorageFailure::BoundsExceeded);
    }
    Ok(())
}

fn check_cas(
    current: Option<&StateSnapshot>,
    expected_revision: u64,
    expected_fence: FenceToken,
) -> Result<u64, StorageFailure> {
    let (actual_revision, actual_fence) = current.map_or((0, 0), |s| (s.revision, s.fence.get()));
    if actual_revision != expected_revision {
        return Err(StorageFailure::GenerationMismatch {
            expected: expected_revision,
            actual: actual_revision,
        });
    }
    if actual_fence != expected_fence.get() {
        return Err(StorageFailure::FenceMismatch {
            expected: expected_fence.get(),
            actual: actual_fence,
        });
    }
    expected_revision
        .checked_add(1)
        .ok_or(StorageFailure::BoundsExceeded)
}

impl HostedStateStore for InMemoryHostedStateStore {
    fn load(&mut self, subject: &[u8]) -> Result<Option<StateSnapshot>, StorageFailure> {
        let mut guard = self.lock()?;
        *guard.load_calls.entry(subject.to_vec()).or_insert(0) += 1;
        if let Some(err) = FailureMode::take_or_clone(&mut guard.config.load_failure, None) {
            return Err(err);
        }
        let key = guard.subject_key(subject);
        Ok(guard.states.get(key).cloned())
    }

    fn commit(
        &mut self,
        subject: &[u8],
        expected_revision: u64,
        expected_fence: FenceToken,
        next_fence: FenceToken,
        state: &[u8],
        audit: &[u8],
        _outbox: &[Vec<u8>],
    ) -> Result<StateCommit, StorageFailure> {
        let mut guard = self.lock()?;
        guard.commit_calls += 1;
        if let Some(err) =
            FailureMode::take_or_clone(&mut guard.config.commit_failure, Some(expected_revision))
        {
            return Err(err);
        }
        if guard.config.validate_record_bounds {
            check_record_bounds(state)?;
            check_record_bounds(audit)?;
        }
        let key = guard.subject_key(subject).to_vec();
        let revision = check_cas(guard.states.get(&key), expected_revision, expected_fence)?;
        guard.states.insert(
            key,
            StateSnapshot {
                bytes: state.to_vec(),
                revision,
                fence: next_fence,
            },
        );
        if guard.config.record_audits {
            guard.audits.push((subject.to_vec(), audit.to_vec()));
        }
        Ok(StateCommit {
            revision,
            fence: next_fence,
        })
    }

    fn load_journal(&mut self, subject: &[u8]) -> Result<Option<JournalSnapshot>, StorageFailure> {
        self.load_journal_from(subject, 0)
    }

    fn load_journal_from(
        &mut self,
        subject: &[u8],
        min_sequence: u64,
    ) -> Result<Option<JournalSnapshot>, StorageFailure> {
        let mut guard = self.lock()?;
        guard.load_journal_calls += 1;
        if let Some(err) = FailureMode::take_or_clone(&mut guard.config.load_journal_failure, None)
        {
            return Err(err);
        }
        let key = guard.subject_key(subject).to_vec();
        let entries: Vec<JournalEntry> = guard
            .journals
            .get(&key)
            .map(|entries| {
                entries
                    .range(min_sequence..)
                    .map(|(sequence, payload)| JournalEntry {
                        sequence: *sequence,
                        payload: payload.clone(),
                    })
                    .collect()
            })
            .unwrap_or_default();
        guard
            .load_journal_from_calls
            .push((min_sequence, entries.len()));
        let head = guard.states.get(&key).cloned();
        match head {
            None if entries.is_empty() => Ok(None),
            None => Err(StorageFailure::Corrupted),
            Some(head) => Ok(Some(JournalSnapshot { head, entries })),
        }
    }

    fn append_journal(
        &mut self,
        subject: &[u8],
        expected_revision: u64,
        expected_fence: FenceToken,
        next_fence: FenceToken,
        head: &[u8],
        event: &[u8],
        audit: &[u8],
        _outbox: &[Vec<u8>],
    ) -> Result<StateCommit, StorageFailure> {
        let mut guard = self.lock()?;
        if let Some(err) = FailureMode::take_or_clone(
            &mut guard.config.append_journal_failure,
            Some(expected_revision),
        ) {
            return Err(err);
        }
        if guard.config.validate_record_bounds {
            check_record_bounds(head)?;
            check_record_bounds(event)?;
            check_record_bounds(audit)?;
        }
        let key = guard.subject_key(subject).to_vec();
        let revision = check_cas(guard.states.get(&key), expected_revision, expected_fence)?;
        guard.states.insert(
            key.clone(),
            StateSnapshot {
                bytes: head.to_vec(),
                revision,
                fence: next_fence,
            },
        );
        guard
            .journals
            .entry(key)
            .or_default()
            .insert(revision, event.to_vec());
        guard.append_sizes.push((head.len(), event.len()));
        if guard.config.record_audits {
            guard.audits.push((subject.to_vec(), audit.to_vec()));
        }
        Ok(StateCommit {
            revision,
            fence: next_fence,
        })
    }

    fn reserve_pending(
        &mut self,
        operation: &[u8],
        request_id: &[u8],
        subject: &[u8],
        request_digest: [u8; 48],
    ) -> Result<(), StorageFailure> {
        let mut guard = self.lock()?;
        if let Some(err) =
            FailureMode::take_or_clone(&mut guard.config.reserve_pending_failure, None)
        {
            return Err(err);
        }
        if guard.config.pending_noop {
            return Ok(());
        }
        let key = (operation.to_vec(), request_id.to_vec());
        if let Some(existing) = guard.pending.get(&key) {
            if existing.subject.as_slice() != subject || existing.request_digest != request_digest {
                return Err(StorageFailure::AlreadyExists);
            }
            return Ok(());
        }
        guard.pending.insert(
            key,
            PendingRecord {
                subject: subject.to_vec(),
                request_digest,
                result: None,
            },
        );
        Ok(())
    }

    fn complete_pending(
        &mut self,
        operation: &[u8],
        request_id: &[u8],
        request_digest: [u8; 48],
        result: &[u8],
        _audit: &[u8],
        _outbox: &[Vec<u8>],
    ) -> Result<(), StorageFailure> {
        let mut guard = self.lock()?;
        if let Some(err) =
            FailureMode::take_or_clone(&mut guard.config.complete_pending_failure, None)
        {
            return Err(err);
        }
        if guard.config.pending_noop {
            return Ok(());
        }
        let key = (operation.to_vec(), request_id.to_vec());
        let Some(entry) = guard.pending.get_mut(&key) else {
            return Err(StorageFailure::NotFound);
        };
        if entry.request_digest != request_digest {
            return Err(StorageFailure::AlreadyExists);
        }
        if let Some(previous) = &entry.result {
            if previous.as_slice() != result {
                return Err(StorageFailure::AlreadyExists);
            }
        } else {
            entry.result = Some(result.to_vec());
        }
        Ok(())
    }

    fn resolve(
        &mut self,
        operation: &[u8],
        request_id: &[u8],
    ) -> Result<PendingResolution, StorageFailure> {
        let mut guard = self.lock()?;
        if let Some(err) = FailureMode::take_or_clone(&mut guard.config.resolve_failure, None) {
            return Err(err);
        }
        if guard.config.pending_noop {
            return Ok(PendingResolution::Absent);
        }
        let key = (operation.to_vec(), request_id.to_vec());
        Ok(match guard.pending.get(&key) {
            None => PendingResolution::Absent,
            Some(PendingRecord {
                request_digest,
                result: None,
                ..
            }) => PendingResolution::Pending {
                request_digest: *request_digest,
            },
            Some(PendingRecord {
                request_digest,
                result: Some(result),
                ..
            }) => PendingResolution::Completed {
                request_digest: *request_digest,
                result: result.clone(),
            },
        })
    }
}

/// Delegates all [`HostedStateStore`] methods of `$ty` to its `$field`.
#[macro_export]
macro_rules! delegate_hosted_state_store {
    ($ty:ty, $field:ident) => {
        impl ::pqvcs_hosted_store::HostedStateStore for $ty {
            fn load(
                &mut self,
                subject: &[u8],
            ) -> Result<Option<::pqvcs_hosted_store::StateSnapshot>, ::pqvcs_server_error::StorageFailure>
            {
                self.$field.load(subject)
            }

            fn commit(
                &mut self,
                subject: &[u8],
                expected_revision: u64,
                expected_fence: ::pqvcs_server_foundation::storage::FenceToken,
                next_fence: ::pqvcs_server_foundation::storage::FenceToken,
                state: &[u8],
                audit: &[u8],
                outbox: &[Vec<u8>],
            ) -> Result<::pqvcs_hosted_store::StateCommit, ::pqvcs_server_error::StorageFailure> {
                self.$field.commit(
                    subject,
                    expected_revision,
                    expected_fence,
                    next_fence,
                    state,
                    audit,
                    outbox,
                )
            }

            fn load_journal(
                &mut self,
                subject: &[u8],
            ) -> Result<
                Option<::pqvcs_hosted_store::JournalSnapshot>,
                ::pqvcs_server_error::StorageFailure,
            > {
                self.$field.load_journal(subject)
            }

            fn load_journal_from(
                &mut self,
                subject: &[u8],
                min_sequence: u64,
            ) -> Result<
                Option<::pqvcs_hosted_store::JournalSnapshot>,
                ::pqvcs_server_error::StorageFailure,
            > {
                self.$field.load_journal_from(subject, min_sequence)
            }

            fn append_journal(
                &mut self,
                subject: &[u8],
                expected_revision: u64,
                expected_fence: ::pqvcs_server_foundation::storage::FenceToken,
                next_fence: ::pqvcs_server_foundation::storage::FenceToken,
                head: &[u8],
                event: &[u8],
                audit: &[u8],
                outbox: &[Vec<u8>],
            ) -> Result<::pqvcs_hosted_store::StateCommit, ::pqvcs_server_error::StorageFailure> {
                self.$field.append_journal(
                    subject,
                    expected_revision,
                    expected_fence,
                    next_fence,
                    head,
                    event,
                    audit,
                    outbox,
                )
            }

            fn reserve_pending(
                &mut self,
                operation: &[u8],
                request_id: &[u8],
                subject: &[u8],
                request_digest: [u8; 48],
            ) -> Result<(), ::pqvcs_server_error::StorageFailure> {
                self.$field
                    .reserve_pending(operation, request_id, subject, request_digest)
            }

            fn complete_pending(
                &mut self,
                operation: &[u8],
                request_id: &[u8],
                request_digest: [u8; 48],
                result: &[u8],
                audit: &[u8],
                outbox: &[Vec<u8>],
            ) -> Result<(), ::pqvcs_server_error::StorageFailure> {
                self.$field.complete_pending(
                    operation,
                    request_id,
                    request_digest,
                    result,
                    audit,
                    outbox,
                )
            }

            fn resolve(
                &mut self,
                operation: &[u8],
                request_id: &[u8],
            ) -> Result<::pqvcs_hosted_store::PendingResolution, ::pqvcs_server_error::StorageFailure>
            {
                self.$field.resolve(operation, request_id)
            }
        }
    };
}

#[cfg(test)]
mod tests;
