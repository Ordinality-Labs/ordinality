use pqvcs_server_error::StorageFailure;
use pqvcs_server_foundation::storage::FenceToken;

#[cfg(feature = "postgres")]
use crate::helpers::{check_id, check_outbox, check_record, decode_u64};
#[cfg(feature = "postgres")]
use crate::{PgHostedStore, CORRUPT};

/// Durable state snapshot returned by HostedStateStore.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateSnapshot {
    /// Canonical serialized reducer state.
    pub bytes: Vec<u8>,
    /// Current revision.
    pub revision: u64,
    /// Current writer fence.
    pub fence: FenceToken,
}

/// State CAS result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StateCommit {
    /// Committed revision.
    pub revision: u64,
    /// Fence associated with the revision.
    pub fence: FenceToken,
}

/// Single append-only journal event row returned by [`HostedStateStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalEntry {
    /// Strictly increasing sequence number within the subject journal.
    pub sequence: u64,
    /// Canonical serialized event payload.
    pub payload: Vec<u8>,
}

/// Durable head record and ordered append-only journal rows for a subject.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalSnapshot {
    /// Subject head row from `pqvcs_hosted_store.state`, containing the current
    /// revision, writer fence, and fixed-size head record (or legacy snapshot).
    pub head: StateSnapshot,
    /// Ordered append-only journal rows for the subject.
    pub entries: Vec<JournalEntry>,
}

/// Durable operation lookup result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PendingResolution {
    /// The operation has not been reserved.
    Absent,
    /// The operation is reserved and awaits recovery.
    Pending {
        /// Digest of the logical request.
        request_digest: [u8; 48],
    },
    /// The operation completed with this exact result.
    Completed {
        /// Digest of the logical request.
        request_digest: [u8; 48],
        /// Committed result bytes.
        result: Vec<u8>,
    },
}

/// Transactional state, audit, outbox and pending-request API implemented by
/// the hosted database adapter.
pub trait HostedStateStore {
    /// Loads state and its CAS coordinates for an exact subject.
    fn load(&mut self, subject: &[u8]) -> Result<Option<StateSnapshot>, StorageFailure>;
    /// Commits the state revision, mandatory audit record and all outbox rows
    /// in one durable transaction.
    #[allow(clippy::too_many_arguments)]
    fn commit(
        &mut self,
        subject: &[u8],
        expected_revision: u64,
        expected_fence: FenceToken,
        next_fence: FenceToken,
        state: &[u8],
        audit: &[u8],
        outbox: &[Vec<u8>],
    ) -> Result<StateCommit, StorageFailure>;
    /// Loads the subject head row and all append-only journal entries in
    /// ascending sequence order.
    fn load_journal(&mut self, subject: &[u8]) -> Result<Option<JournalSnapshot>, StorageFailure>;
    /// Loads the subject head row and append-only journal entries with
    /// `sequence >= min_sequence` in ascending sequence order.
    fn load_journal_from(
        &mut self,
        subject: &[u8],
        min_sequence: u64,
    ) -> Result<Option<JournalSnapshot>, StorageFailure> {
        let Some(mut snapshot) = self.load_journal(subject)? else {
            return Ok(None);
        };
        snapshot
            .entries
            .retain(|entry| entry.sequence >= min_sequence);
        Ok(Some(snapshot))
    }
    /// Atomically advances the subject head revision and writer fence while
    /// appending one event row to the subject journal, plus mandatory audit
    /// and outbox rows, in one durable transaction.
    #[allow(clippy::too_many_arguments)]
    fn append_journal(
        &mut self,
        subject: &[u8],
        expected_revision: u64,
        expected_fence: FenceToken,
        next_fence: FenceToken,
        head: &[u8],
        event: &[u8],
        audit: &[u8],
        outbox: &[Vec<u8>],
    ) -> Result<StateCommit, StorageFailure>;
    /// Durably reserves an operation/request pair before external fanout.
    fn reserve_pending(
        &mut self,
        operation: &[u8],
        request_id: &[u8],
        subject: &[u8],
        request_digest: [u8; 48],
    ) -> Result<(), StorageFailure>;
    /// Completes a reserved request with result, audit and outbox atomically.
    fn complete_pending(
        &mut self,
        operation: &[u8],
        request_id: &[u8],
        request_digest: [u8; 48],
        result: &[u8],
        audit: &[u8],
        outbox: &[Vec<u8>],
    ) -> Result<(), StorageFailure>;
    /// Resolves an operation to absent, pending or its exact result.
    fn resolve(
        &mut self,
        operation: &[u8],
        request_id: &[u8],
    ) -> Result<PendingResolution, StorageFailure>;
}

#[cfg(feature = "postgres")]
impl HostedStateStore for PgHostedStore {
    fn load(&mut self, subject: &[u8]) -> Result<Option<StateSnapshot>, StorageFailure> {
        check_record(subject)?;
        let mut fresh = self.checkout()?;
        let row = fresh.query_opt("SELECT revision,fence,state FROM pqvcs_hosted_store.state WHERE scope_key=$1 AND subject=$2", &[&&self.scope_key[..], &subject])?;
        row.map(|r| {
            Ok(StateSnapshot {
                revision: decode_u64(&r.get::<_, Vec<u8>>(0))?,
                fence: FenceToken::new(decode_u64(&r.get::<_, Vec<u8>>(1))?),
                bytes: r.get(2),
            })
        })
        .transpose()
    }
    fn commit(
        &mut self,
        subject: &[u8],
        expected_revision: u64,
        expected_fence: FenceToken,
        next_fence: FenceToken,
        state: &[u8],
        audit: &[u8],
        outbox: &[Vec<u8>],
    ) -> Result<StateCommit, StorageFailure> {
        check_record(subject)?;
        check_record(state)?;
        check_record(audit)?;
        check_outbox(outbox)?;
        let next_revision = expected_revision
            .checked_add(1)
            .ok_or(StorageFailure::BoundsExceeded)?;
        let mut client = self.checkout()?;
        let mut tx = client.begin_durable(self.config.statement_timeout)?;
        let current = tx.query_opt("SELECT revision,fence FROM pqvcs_hosted_store.state WHERE scope_key=$1 AND subject=$2 FOR UPDATE", &[&&self.scope_key[..], &subject])?;
        match current {
            None if expected_revision != 0 => {
                return Err(StorageFailure::GenerationMismatch {
                    expected: expected_revision,
                    actual: 0,
                })
            }
            None => {
                let inserted: i64 = tx
                    .query_one(
                        "WITH state_ins AS ( \
                            INSERT INTO pqvcs_hosted_store.state(scope_key,subject,revision,fence,state) \
                            VALUES($1,$2,$3,$4,$5) RETURNING 1 \
                         ), audit_ins AS ( \
                            INSERT INTO pqvcs_hosted_store.audit(scope_key,subject,payload) \
                            SELECT $1,$2,$6 FROM state_ins \
                         ), outbox_ins AS ( \
                            INSERT INTO pqvcs_hosted_store.outbox(scope_key,subject,payload) \
                            SELECT $1,$2,u.payload \
                            FROM unnest($7::bytea[]) WITH ORDINALITY AS u(payload,ord) \
                            WHERE EXISTS (SELECT 1 FROM state_ins) \
                            ORDER BY u.ord \
                         ) \
                         SELECT count(*)::bigint FROM state_ins",
                        &[
                            &&self.scope_key[..],
                            &subject,
                            &&next_revision.to_be_bytes()[..],
                            &&next_fence.get().to_be_bytes()[..],
                            &state,
                            &audit,
                            &outbox,
                        ],
                    )?
                    .get(0);
                if inserted != 1 {
                    return Err(CORRUPT);
                }
            }
            Some(row) => {
                let actual_revision = decode_u64(&row.get::<_, Vec<u8>>(0))?;
                let actual_fence = decode_u64(&row.get::<_, Vec<u8>>(1))?;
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
                let changed: i64 = tx
                    .query_one(
                        "WITH state_upd AS ( \
                            UPDATE pqvcs_hosted_store.state \
                            SET revision=$3,fence=$4,state=$5 \
                            WHERE scope_key=$1 AND subject=$2 AND revision=$6 AND fence=$7 \
                            RETURNING 1 \
                         ), audit_ins AS ( \
                            INSERT INTO pqvcs_hosted_store.audit(scope_key,subject,payload) \
                            SELECT $1,$2,$8 FROM state_upd \
                         ), outbox_ins AS ( \
                            INSERT INTO pqvcs_hosted_store.outbox(scope_key,subject,payload) \
                            SELECT $1,$2,u.payload \
                            FROM unnest($9::bytea[]) WITH ORDINALITY AS u(payload,ord) \
                            WHERE EXISTS (SELECT 1 FROM state_upd) \
                            ORDER BY u.ord \
                         ) \
                         SELECT count(*)::bigint FROM state_upd",
                        &[
                            &&self.scope_key[..],
                            &subject,
                            &&next_revision.to_be_bytes()[..],
                            &&next_fence.get().to_be_bytes()[..],
                            &state,
                            &&expected_revision.to_be_bytes()[..],
                            &&expected_fence.get().to_be_bytes()[..],
                            &audit,
                            &outbox,
                        ],
                    )?
                    .get(0);
                if changed != 1 {
                    return Err(CORRUPT);
                }
            }
        }
        tx.commit()?;
        let _hold = self.hold_for_independent_verification(client);
        let snapshot = self.load(subject)?.ok_or(CORRUPT)?;
        if snapshot.revision != next_revision
            || snapshot.fence != next_fence
            || snapshot.bytes != state
        {
            return Err(CORRUPT);
        }
        Ok(StateCommit {
            revision: next_revision,
            fence: next_fence,
        })
    }
    fn load_journal(&mut self, subject: &[u8]) -> Result<Option<JournalSnapshot>, StorageFailure> {
        self.load_journal_impl(subject)
    }
    fn load_journal_from(
        &mut self,
        subject: &[u8],
        min_sequence: u64,
    ) -> Result<Option<JournalSnapshot>, StorageFailure> {
        self.load_journal_from_impl(subject, min_sequence)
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
        outbox: &[Vec<u8>],
    ) -> Result<StateCommit, StorageFailure> {
        check_record(subject)?;
        check_record(head)?;
        check_record(event)?;
        check_record(audit)?;
        check_outbox(outbox)?;
        let next_revision = expected_revision
            .checked_add(1)
            .ok_or(StorageFailure::BoundsExceeded)?;
        let seq_bytes = next_revision.to_be_bytes();
        let mut client = self.checkout()?;
        let mut tx = client.begin_durable(self.config.statement_timeout)?;
        let current = tx.query_opt(
            "SELECT revision,fence FROM pqvcs_hosted_store.state WHERE scope_key=$1 AND subject=$2 FOR UPDATE",
            &[&&self.scope_key[..], &subject],
        )?;
        match current {
            None if expected_revision != 0 => {
                return Err(StorageFailure::GenerationMismatch {
                    expected: expected_revision,
                    actual: 0,
                });
            }
            None => {
                let inserted: i64 = tx
                    .query_one(
                        "WITH state_ins AS ( \
                            INSERT INTO pqvcs_hosted_store.state(scope_key,subject,revision,fence,state) \
                            VALUES($1,$2,$3,$4,$5) RETURNING 1 \
                         ), journal_ins AS ( \
                            INSERT INTO pqvcs_hosted_store.journal(scope_key,subject,sequence,payload) \
                            SELECT $1,$2,$3,$6 FROM state_ins \
                         ), audit_ins AS ( \
                            INSERT INTO pqvcs_hosted_store.audit(scope_key,subject,payload) \
                            SELECT $1,$2,$7 FROM state_ins \
                         ), outbox_ins AS ( \
                            INSERT INTO pqvcs_hosted_store.outbox(scope_key,subject,payload) \
                            SELECT $1,$2,u.payload \
                            FROM unnest($8::bytea[]) WITH ORDINALITY AS u(payload,ord) \
                            WHERE EXISTS (SELECT 1 FROM state_ins) \
                            ORDER BY u.ord \
                         ) \
                         SELECT count(*)::bigint FROM state_ins",
                        &[
                            &&self.scope_key[..],
                            &subject,
                            &&seq_bytes[..],
                            &&next_fence.get().to_be_bytes()[..],
                            &head,
                            &event,
                            &audit,
                            &outbox,
                        ],
                    )?
                    .get(0);
                if inserted != 1 {
                    return Err(CORRUPT);
                }
            }
            Some(row) => {
                let actual_revision = decode_u64(&row.get::<_, Vec<u8>>(0))?;
                let actual_fence = decode_u64(&row.get::<_, Vec<u8>>(1))?;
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
                let changed: i64 = tx
                    .query_one(
                        "WITH state_upd AS ( \
                            UPDATE pqvcs_hosted_store.state \
                            SET revision=$3,fence=$4,state=$5 \
                            WHERE scope_key=$1 AND subject=$2 AND revision=$6 AND fence=$7 \
                            RETURNING 1 \
                         ), journal_ins AS ( \
                            INSERT INTO pqvcs_hosted_store.journal(scope_key,subject,sequence,payload) \
                            SELECT $1,$2,$3,$8 FROM state_upd \
                         ), audit_ins AS ( \
                            INSERT INTO pqvcs_hosted_store.audit(scope_key,subject,payload) \
                            SELECT $1,$2,$9 FROM state_upd \
                         ), outbox_ins AS ( \
                            INSERT INTO pqvcs_hosted_store.outbox(scope_key,subject,payload) \
                            SELECT $1,$2,u.payload \
                            FROM unnest($10::bytea[]) WITH ORDINALITY AS u(payload,ord) \
                            WHERE EXISTS (SELECT 1 FROM state_upd) \
                            ORDER BY u.ord \
                         ) \
                         SELECT count(*)::bigint FROM state_upd",
                        &[
                            &&self.scope_key[..],
                            &subject,
                            &&seq_bytes[..],
                            &&next_fence.get().to_be_bytes()[..],
                            &head,
                            &&expected_revision.to_be_bytes()[..],
                            &&expected_fence.get().to_be_bytes()[..],
                            &event,
                            &audit,
                            &outbox,
                        ],
                    )?
                    .get(0);
                if changed != 1 {
                    return Err(CORRUPT);
                }
            }
        }
        tx.commit()?;
        let (_held, mut fresh) = self.checkout_verification(client)?;
        let head_row = fresh
            .query_opt(
                "SELECT revision,fence,state FROM pqvcs_hosted_store.state WHERE scope_key=$1 AND subject=$2",
                &[&&self.scope_key[..], &subject],
            )?
            .ok_or(CORRUPT)?;
        let stored_revision = decode_u64(&head_row.get::<_, Vec<u8>>(0))?;
        let stored_fence = FenceToken::new(decode_u64(&head_row.get::<_, Vec<u8>>(1))?);
        let stored_head: Vec<u8> = head_row.get(2);
        let event_row = fresh
            .query_opt(
                "SELECT payload FROM pqvcs_hosted_store.journal WHERE scope_key=$1 AND subject=$2 AND sequence=$3",
                &[&&self.scope_key[..], &subject, &&seq_bytes[..]],
            )?
            .ok_or(CORRUPT)?;
        let stored_event: Vec<u8> = event_row.get(0);
        if stored_revision != next_revision
            || stored_fence != next_fence
            || stored_head != head
            || stored_event != event
        {
            return Err(CORRUPT);
        }
        Ok(StateCommit {
            revision: next_revision,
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
        check_id(operation)?;
        check_id(request_id)?;
        check_record(subject)?;
        let mut client = self.checkout()?;
        let mut tx = client.begin_durable(self.config.statement_timeout)?;
        let inserted = tx.execute("INSERT INTO pqvcs_hosted_store.pending(scope_key,operation,request_id,subject,request_digest,status) VALUES($1,$2,$3,$4,$5,0) ON CONFLICT(scope_key,operation,request_id) DO NOTHING", &[&&self.scope_key[..], &operation, &request_id, &subject, &&request_digest[..]])?;
        if inserted == 0 {
            let row = tx.query_one("SELECT request_digest,subject FROM pqvcs_hosted_store.pending WHERE scope_key=$1 AND operation=$2 AND request_id=$3 FOR UPDATE", &[&&self.scope_key[..], &operation, &request_id])?;
            let digest: Vec<u8> = row.get(0);
            let prior_subject: Vec<u8> = row.get(1);
            if digest.as_slice() != request_digest || prior_subject != subject {
                return Err(StorageFailure::AlreadyExists);
            }
        }
        tx.commit()?;
        let _hold = self.hold_for_independent_verification(client);
        match self.resolve(operation, request_id)? {
            PendingResolution::Pending {
                request_digest: digest,
            } if digest == request_digest => Ok(()),
            _ => Err(CORRUPT),
        }
    }
    fn complete_pending(
        &mut self,
        operation: &[u8],
        request_id: &[u8],
        request_digest: [u8; 48],
        result: &[u8],
        audit: &[u8],
        outbox: &[Vec<u8>],
    ) -> Result<(), StorageFailure> {
        check_id(operation)?;
        check_id(request_id)?;
        check_record(result)?;
        check_record(audit)?;
        check_outbox(outbox)?;
        let mut client = self.checkout()?;
        let mut tx = client.begin_durable(self.config.statement_timeout)?;
        let row = tx.query_opt("SELECT subject,request_digest,status,result FROM pqvcs_hosted_store.pending WHERE scope_key=$1 AND operation=$2 AND request_id=$3 FOR UPDATE", &[&&self.scope_key[..], &operation, &request_id])?.ok_or(StorageFailure::NotFound)?;
        let _subject: Vec<u8> = row.get(0);
        let digest: Vec<u8> = row.get(1);
        let status: i16 = row.get(2);
        let previous: Option<Vec<u8>> = row.get(3);
        if digest.as_slice() != request_digest {
            return Err(StorageFailure::AlreadyExists);
        }
        if status == 1 {
            return if previous.as_deref() == Some(result) {
                Ok(())
            } else {
                Err(StorageFailure::AlreadyExists)
            };
        }
        if status != 0 {
            return Err(CORRUPT);
        }
        let changed: i64 = tx
            .query_one(
                "WITH pending_upd AS ( \
                    UPDATE pqvcs_hosted_store.pending \
                    SET status=1,result=$4 \
                    WHERE scope_key=$1 AND operation=$2 AND request_id=$3 AND status=0 \
                    RETURNING subject \
                 ), audit_ins AS ( \
                    INSERT INTO pqvcs_hosted_store.audit(scope_key,subject,payload) \
                    SELECT $1,subject,$5 FROM pending_upd \
                 ), outbox_ins AS ( \
                    INSERT INTO pqvcs_hosted_store.outbox(scope_key,subject,payload) \
                    SELECT $1,pending_upd.subject,u.payload \
                    FROM pending_upd \
                    CROSS JOIN unnest($6::bytea[]) WITH ORDINALITY AS u(payload,ord) \
                    ORDER BY u.ord \
                 ) \
                 SELECT count(*)::bigint FROM pending_upd",
                &[
                    &&self.scope_key[..],
                    &operation,
                    &request_id,
                    &result,
                    &audit,
                    &outbox,
                ],
            )?
            .get(0);
        if changed != 1 {
            return Err(CORRUPT);
        }
        tx.commit()?;
        let _hold = self.hold_for_independent_verification(client);
        match self.resolve(operation, request_id)? {
            PendingResolution::Completed {
                request_digest: digest,
                result: stored,
            } if digest == request_digest && stored == result => Ok(()),
            _ => Err(CORRUPT),
        }
    }
    fn resolve(
        &mut self,
        operation: &[u8],
        request_id: &[u8],
    ) -> Result<PendingResolution, StorageFailure> {
        check_id(operation)?;
        check_id(request_id)?;
        let mut fresh = self.checkout()?;
        let row = fresh.query_opt("SELECT request_digest,status,result FROM pqvcs_hosted_store.pending WHERE scope_key=$1 AND operation=$2 AND request_id=$3", &[&&self.scope_key[..], &operation, &request_id])?;
        let Some(row) = row else {
            return Ok(PendingResolution::Absent);
        };
        let raw: Vec<u8> = row.get(0);
        let digest: [u8; 48] = raw.as_slice().try_into().map_err(|_| CORRUPT)?;
        match row.get::<_, i16>(1) {
            0 => Ok(PendingResolution::Pending {
                request_digest: digest,
            }),
            1 => Ok(PendingResolution::Completed {
                request_digest: digest,
                result: row.get::<_, Option<Vec<u8>>>(2).ok_or(CORRUPT)?,
            }),
            _ => Err(CORRUPT),
        }
    }
}
