//! Fenced PostgreSQL operation transactions and acknowledgement rereads.
//!
//! This module is the M8 transaction boundary for hosted effects. It keeps
//! reservations, immutable no-replace object publication, state revision/fence
//! compare-and-swap, quota usage, the exact result, mandatory audit and outbox
//! rows inside the store boundary. A coordinator may acknowledge only after an
//! independent coverage port covers the exact committed effect digest. Local
//! tests are synthetic contract tests; they are not live PostgreSQL or W3
//! qualification evidence.

#[cfg(feature = "postgres")]
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::error::Error;
use std::fmt;

#[cfg(any(feature = "postgres", test))]
use pqvcs_server_error::BackendError;
use pqvcs_server_error::{BackendErrorKind, StorageFailure};
use pqvcs_server_foundation::storage::{FenceToken, StoragePath};

#[cfg(feature = "postgres")]
use crate::pool::DurableTx;
#[cfg(any(feature = "postgres", test))]
use crate::{check_file, check_id, check_outbox, check_record, sha384, CORRUPT};
#[cfg(feature = "postgres")]
use crate::{decode_u64, fresh_fence, PgHostedStore};
use crate::{MAX_ID_BYTES, MAX_RECORD_BYTES};

/// Maximum immutable objects attached to one fenced operation.
pub const MAX_TRANSACTION_OBJECTS: usize = 64;
/// Maximum quota resources charged by one fenced operation.
pub const MAX_QUOTA_CHARGES: usize = 64;

#[cfg(any(feature = "postgres", test))]
pub(crate) const TRANSACTION_SCHEMA_SQL: &str = "
CREATE TABLE IF NOT EXISTS pqvcs_hosted_store.tx_intents (
 scope_key BYTEA NOT NULL CHECK(octet_length(scope_key)=48),
 operation BYTEA NOT NULL CHECK(octet_length(operation)>0 AND octet_length(operation)<=128),
 request_id BYTEA NOT NULL CHECK(octet_length(request_id)>0 AND octet_length(request_id)<=128),
 subject BYTEA NOT NULL CHECK(octet_length(subject)>0),
 actor BYTEA NOT NULL CHECK(octet_length(actor)>0 AND octet_length(actor)<=128),
 request_digest BYTEA NOT NULL CHECK(octet_length(request_digest)=48),
 reservation_fence BIGINT NOT NULL CHECK(reservation_fence>0),
 reserved_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 status SMALLINT NOT NULL CHECK(status IN (0,1)),
 result BYTEA,
 revision BIGINT,
 fence BIGINT,
 state_digest BYTEA,
 audit_digest BYTEA,
 outbox_digest BYTEA,
 quota_digest BYTEA,
 effect_digest BYTEA,
 PRIMARY KEY(scope_key,operation,request_id),
 CHECK((status=0 AND result IS NULL AND revision IS NULL AND fence IS NULL AND state_digest IS NULL AND audit_digest IS NULL AND outbox_digest IS NULL AND quota_digest IS NULL AND effect_digest IS NULL)
    OR (status=1 AND result IS NOT NULL AND revision IS NOT NULL AND fence IS NOT NULL
        AND state_digest IS NOT NULL AND octet_length(state_digest)=48
        AND audit_digest IS NOT NULL AND octet_length(audit_digest)=48
        AND outbox_digest IS NOT NULL AND octet_length(outbox_digest)=48
        AND quota_digest IS NOT NULL AND octet_length(quota_digest)=48
        AND effect_digest IS NOT NULL AND octet_length(effect_digest)=48)));
ALTER TABLE pqvcs_hosted_store.tx_intents
 ADD COLUMN IF NOT EXISTS reserved_at TIMESTAMPTZ NOT NULL DEFAULT now();
CREATE UNIQUE INDEX IF NOT EXISTS tx_intents_pending_subject
 ON pqvcs_hosted_store.tx_intents(scope_key,operation,subject) WHERE status=0;
CREATE TABLE IF NOT EXISTS pqvcs_hosted_store.tx_quota (
 scope_key BYTEA NOT NULL CHECK(octet_length(scope_key)=48),
 subject BYTEA NOT NULL,
 resource BYTEA NOT NULL CHECK(octet_length(resource)>0 AND octet_length(resource)<=128),
 used BIGINT NOT NULL CHECK(used>=0), PRIMARY KEY(scope_key,subject,resource));
";

/// Bounded identity of one logical operation reservation.
///
/// `request_digest` must cover every canonical logical input byte that may
/// affect the effect, excluding transport nonces and challenge values. The
/// coordinator relies on that digest to distinguish an exact retry from a
/// changed intent before enforcing a new-write quota.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationIntent {
    /// Canonical operation name or identifier.
    pub operation: Vec<u8>,
    /// Bounded caller-supplied request identifier.
    pub request_id: Vec<u8>,
    /// Exact state subject being mutated.
    pub subject: Vec<u8>,
    /// Bounded authenticated actor identifier or digest.
    pub actor: Vec<u8>,
    /// Canonical logical request digest.
    pub request_digest: [u8; 48],
}

/// One immutable byte object published with no replacement before the state commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImmutableObject {
    /// Scoped relative object path.
    pub path: StoragePath,
    /// Exact immutable bytes.
    pub bytes: Vec<u8>,
}

/// One bounded quota charge evaluated atomically in the commit transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuotaCharge {
    /// Scoped quota resource name.
    pub resource: Vec<u8>,
    /// Units consumed by this operation.
    pub amount: u64,
    /// Effective caller/terms/hard-ceiling limit supplied by admission.
    pub limit: u64,
}

/// Atomic state/result/audit/outbox/quota commit input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitInput {
    /// Expected current revision; zero is the creation revision.
    pub expected_revision: u64,
    /// Expected current fence; zero is the creation fence.
    pub expected_fence: FenceToken,
    /// Complete replacement reducer state bytes.
    pub state: Vec<u8>,
    /// Exact operation result bytes eligible for later inert replay.
    pub result: Vec<u8>,
    /// Mandatory scoped audit record.
    pub audit: Vec<u8>,
    /// Transactional outbox rows.
    pub outbox: Vec<Vec<u8>>,
    /// Quota charges evaluated and persisted atomically.
    pub quota: Vec<QuotaCharge>,
    /// Optional append-only journal entry inserted at `next_revision` inside the
    /// same atomic transaction. `None` preserves existing full-state behavior.
    pub journal_entry: Option<Vec<u8>>,
    /// Optional legacy snapshot events migrated atomically into
    /// `pqvcs_hosted_store.journal` at sequences `1..=len` on the first
    /// journaled transactional commit. Empty for steady-state commits.
    pub journal_backfill: Vec<Vec<u8>>,
}

/// Complete fenced operation input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationRequest {
    /// Reservation identity.
    pub intent: OperationIntent,
    /// Immutable writes staged before the atomic commit.
    pub objects: Vec<ImmutableObject>,
    /// Atomic commit input.
    pub commit: CommitInput,
}

/// Digest-bound receipt for one committed fenced effect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FencedCommitReceipt {
    /// Committed subject revision.
    pub revision: u64,
    /// Freshly allocated writer fence.
    pub fence: FenceToken,
    /// Exact result bytes reread from authoritative storage.
    pub result: Vec<u8>,
    /// SHA-384 of the committed state bytes.
    pub state_digest: [u8; 48],
    /// SHA-384 of the mandatory audit payload.
    pub audit_digest: [u8; 48],
    /// Canonical SHA-384 over all transactional outbox payloads.
    pub outbox_digest: [u8; 48],
    /// Canonical SHA-384 over all quota charges and resulting usage.
    pub quota_digest: [u8; 48],
    /// Domain-separated digest binding every committed effect component.
    pub effect_digest: [u8; 48],
}

/// Authoritative resolution of an operation/request pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FencedResolution {
    /// No reservation exists.
    Absent,
    /// A pending reservation exists.
    Pending {
        /// Complete stored reservation identity, including actor and subject.
        intent: OperationIntent,
        /// Fence allocated when the reservation became durable.
        reservation_fence: u64,
    },
    /// The operation committed and its exact receipt is durable.
    Committed {
        /// Complete stored reservation identity, including actor and subject.
        intent: OperationIntent,
        /// Digest-bound committed receipt.
        receipt: Box<FencedCommitReceipt>,
    },
}

/// Reread receipt for an immutable no-replace write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImmutableWriteReceipt {
    /// SHA-384 of the exact stored bytes.
    pub digest: [u8; 48],
    /// Object generation reread after publication.
    pub generation: u64,
    /// Object fence reread after publication.
    pub fence: FenceToken,
    /// Whether the object already existed with exactly these bytes.
    pub existed: bool,
}

/// Durable storage operations required by the fenced transaction coordinator.
///
/// Implementations must perform every write inside the database transaction,
/// not as a client-side check followed by a write. Read methods are fresh
/// authoritative rereads. A classified CAS, collision or quota error means the
/// implementation did not commit the effect; an unclassified error after
/// dispatch is uncertainty and is conservatively surfaced as indeterminate by
/// the coordinator.
pub trait FencedTransactionStore {
    /// Resolves one operation/request through a fresh authoritative read.
    fn resolve_operation(
        &mut self,
        operation: &[u8],
        request_id: &[u8],
    ) -> Result<FencedResolution, StorageFailure>;

    /// Durably reserves one pending intent after checking the expected state
    /// coordinates and quota in the same store transaction. Exact existing
    /// reservations are idempotent; changed request bytes or another pending
    /// writer for the subject are collisions. The final commit repeats these
    /// checks atomically because precheck results may become stale.
    fn reserve_operation(
        &mut self,
        intent: &OperationIntent,
        commit: &CommitInput,
    ) -> Result<(), StorageFailure>;

    /// Publishes bytes with no replacement and rereads the exact bytes and
    /// metadata through a fresh authoritative connection before returning.
    fn write_no_replace(
        &mut self,
        path: &StoragePath,
        bytes: &[u8],
    ) -> Result<ImmutableWriteReceipt, StorageFailure>;

    /// Deletes an object only when its generation and fence still match.
    fn delete_no_replace(
        &mut self,
        path: &StoragePath,
        generation: u64,
        fence: FenceToken,
    ) -> Result<(), StorageFailure>;

    /// Atomically commits state, result, quota, mandatory audit and outbox for
    /// a pending intent while the exact staged objects remain pinned by the
    /// same transaction, then rereads every component through a fresh
    /// authoritative connection.
    fn commit_operation(
        &mut self,
        intent: &OperationIntent,
        objects: &[ImmutableObject],
        commit: &CommitInput,
    ) -> Result<FencedCommitReceipt, StorageFailure>;

    /// Releases a pending reservation fenced by its `reservation_fence` when
    /// the operation will not commit (for example, after a pre-commit rollback
    /// or when a resumed pending intent evaluates to denial).
    ///
    /// Implementations must only remove a row that is still `Pending` with the
    /// exact `reservation_fence`, never a committed receipt or a newer fence.
    fn abort_pending_operation(
        &mut self,
        _operation: &[u8],
        _request_id: &[u8],
        _reservation_fence: u64,
    ) -> Result<(), StorageFailure> {
        Ok(())
    }
}

/// Independent durability coverage for a committed transaction.
///
/// Production implementations must check independently durable ordered journal
/// coverage and the exact safety floor for this effect. A process-local flag
/// is only a synthetic development control and is never live qualification
/// evidence.
pub trait TransactionCoverage {
    /// Returns true only when the exact committed effect is independently covered.
    fn covers_commit(&mut self, commit: &FencedCommitReceipt) -> Result<bool, StorageFailure>;
}

/// Whether a successful operation is the first acknowledgement or an exact replay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransactionDisposition {
    /// First acknowledgement after fresh commit, reread and coverage.
    Accepted,
    /// Exact authorized retry returning the original committed result.
    InertRetry,
}

/// Successful fenced transaction outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransactionSuccess {
    /// First acknowledgement or exact replay.
    pub disposition: TransactionDisposition,
    /// Exact committed and covered receipt.
    pub receipt: FencedCommitReceipt,
}

/// Fail-closed transaction failure. Payload bytes are never carried in errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransactionFailure {
    /// The caller supplied an unbounded or internally inconsistent input.
    InvalidInput(&'static str),
    /// A changed intent, subject collision, stale revision or stale fence lost.
    Conflict(&'static str),
    /// An atomic quota charge exceeded its effective limit.
    QuotaExceeded,
    /// The effect may be committed but cannot yet be acknowledged. Resolve the
    /// same operation/request instead of repeating any external effect.
    Indeterminate,
    /// The store or coverage dependency is unavailable before dispatch.
    Unavailable,
    /// Authoritative rereads or stored bytes failed integrity comparison.
    Corrupted,
}

impl fmt::Display for TransactionFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidInput(detail) => {
                return write!(f, "invalid fenced transaction input: {detail}")
            }
            Self::Conflict(detail) => return write!(f, "fenced transaction conflict: {detail}"),
            Self::QuotaExceeded => "fenced transaction quota exceeded",
            Self::Indeterminate => "fenced transaction outcome is indeterminate",
            Self::Unavailable => "fenced transaction dependency unavailable",
            Self::Corrupted => "fenced transaction authoritative reread corrupted",
        })
    }
}
impl Error for TransactionFailure {}

/// Coordinates reservation, immutable publication, atomic commit, coverage and
/// exact retry reconciliation for one store/coverage pair.
pub struct TransactionCoordinator<S, C> {
    store: S,
    coverage: C,
}

impl<S: FencedTransactionStore, C: TransactionCoverage> TransactionCoordinator<S, C> {
    /// Creates a coordinator. Admission, rights and clock checks remain the
    /// service boundary's responsibility and are not bypassed here.
    pub const fn new(store: S, coverage: C) -> Self {
        Self { store, coverage }
    }

    /// Returns the wrapped ports.
    pub fn into_parts(self) -> (S, C) {
        (self.store, self.coverage)
    }

    /// Reads durable audit payloads for one subject in insertion order.
    pub fn read_audit_payloads(&mut self, subject: &[u8]) -> Result<Vec<Vec<u8>>, StorageFailure>
    where
        S: crate::HostedAuditReplay,
    {
        self.store.read_audit_payloads(subject)
    }

    /// Resolves an operation through the same authoritative pre-dispatch
    /// classification used by [`Self::execute`]. Service boundaries can use
    /// this to avoid recomputing reducer input for an already committed exact
    /// retry; acknowledgement still requires `execute` so coverage is checked.
    pub fn resolve_operation(
        &mut self,
        operation: &[u8],
        request_id: &[u8],
    ) -> Result<FencedResolution, TransactionFailure> {
        self.store
            .resolve_operation(operation, request_id)
            .map_err(pre_dispatch_failure)
    }

    /// Releases a pending reservation fenced by its `reservation_fence` when
    /// the service boundary determines a resumed pending intent must not
    /// commit.
    pub fn abort_pending_operation(
        &mut self,
        operation: &[u8],
        request_id: &[u8],
        reservation_fence: u64,
    ) -> Result<(), TransactionFailure> {
        self.store
            .abort_pending_operation(operation, request_id, reservation_fence)
            .map_err(pre_dispatch_failure)
    }

    /// Executes or reconciles one complete logical operation.
    ///
    /// Existing completed work is resolved before any new-write quota check.
    /// An exact completed retry is inert. A pending exact reservation resumes
    /// the same deterministic intent; because no-replace writes compare exact
    /// bytes, interrupted staging is not repeated as a new effect. Errors
    /// after atomic commit dispatch are indeterminate rather than success or
    /// absence.
    pub fn execute(
        &mut self,
        request: OperationRequest,
    ) -> Result<TransactionSuccess, TransactionFailure> {
        validate_request(&request)?;
        let operation = request.intent.operation.as_slice();
        let request_id = request.intent.request_id.as_slice();
        match self
            .store
            .resolve_operation(operation, request_id)
            .map_err(pre_dispatch_failure)?
        {
            FencedResolution::Committed { intent, receipt } => {
                if intent != request.intent {
                    return Err(TransactionFailure::Conflict("reservation identity changed"));
                }
                return self.acknowledge(*receipt, TransactionDisposition::InertRetry);
            }
            FencedResolution::Pending { intent, .. } => {
                if intent != request.intent {
                    return Err(TransactionFailure::Conflict(
                        "pending reservation identity changed",
                    ));
                }
                self.store
                    .reserve_operation(&request.intent, &request.commit)
                    .map_err(pre_dispatch_failure)?;
            }
            FencedResolution::Absent => {
                self.store
                    .reserve_operation(&request.intent, &request.commit)
                    .map_err(pre_dispatch_failure)?;
            }
        }

        for object in &request.objects {
            self.store
                .write_no_replace(&object.path, &object.bytes)
                .map_err(pre_dispatch_failure)?;
        }

        let receipt =
            match self
                .store
                .commit_operation(&request.intent, &request.objects, &request.commit)
            {
                Ok(receipt) => receipt,
                Err(StorageFailure::AlreadyExists) => {
                    match self.store.resolve_operation(operation, request_id) {
                        Ok(FencedResolution::Committed { intent, receipt })
                            if intent == request.intent =>
                        {
                            return self.acknowledge(*receipt, TransactionDisposition::InertRetry)
                        }
                        Ok(_) => {
                            return Err(TransactionFailure::Conflict("durable coordinates changed"))
                        }
                        Err(error) => return Err(post_dispatch_failure(error)),
                    }
                }
                Err(error) => return Err(post_dispatch_failure(error)),
            };
        self.acknowledge(receipt, TransactionDisposition::Accepted)
    }

    fn acknowledge(
        &mut self,
        receipt: FencedCommitReceipt,
        disposition: TransactionDisposition,
    ) -> Result<TransactionSuccess, TransactionFailure> {
        match self.coverage.covers_commit(&receipt) {
            Ok(true) => Ok(TransactionSuccess {
                disposition,
                receipt,
            }),
            Ok(false) | Err(_) => Err(TransactionFailure::Indeterminate),
        }
    }
}

fn pre_dispatch_failure(error: StorageFailure) -> TransactionFailure {
    match error {
        StorageFailure::AlreadyExists
        | StorageFailure::GenerationMismatch { .. }
        | StorageFailure::FenceMismatch { .. } => {
            TransactionFailure::Conflict("durable coordinates changed")
        }
        StorageFailure::Backend(backend)
            if backend.kind() == BackendErrorKind::CapacityExceeded
                && backend.detail() == Some("transaction quota exceeded") =>
        {
            TransactionFailure::QuotaExceeded
        }
        StorageFailure::Corrupted => TransactionFailure::Corrupted,
        StorageFailure::InvalidPath | StorageFailure::BoundsExceeded => {
            TransactionFailure::InvalidInput("store boundary rejected input")
        }
        _ => TransactionFailure::Unavailable,
    }
}

fn post_dispatch_failure(error: StorageFailure) -> TransactionFailure {
    match error {
        StorageFailure::AlreadyExists
        | StorageFailure::GenerationMismatch { .. }
        | StorageFailure::FenceMismatch { .. } => {
            TransactionFailure::Conflict("durable coordinates changed")
        }
        StorageFailure::Backend(backend)
            if backend.kind() == BackendErrorKind::CapacityExceeded
                && backend.detail() == Some("transaction quota exceeded") =>
        {
            TransactionFailure::QuotaExceeded
        }
        StorageFailure::Corrupted => TransactionFailure::Corrupted,
        _ => TransactionFailure::Indeterminate,
    }
}

fn validate_request(request: &OperationRequest) -> Result<(), TransactionFailure> {
    validate_intent(&request.intent).map_err(TransactionFailure::InvalidInput)?;
    validate_commit(&request.commit).map_err(TransactionFailure::InvalidInput)?;
    if request.objects.len() > MAX_TRANSACTION_OBJECTS {
        return Err(TransactionFailure::InvalidInput(
            "too many immutable objects",
        ));
    }
    let mut paths = BTreeSet::new();
    for object in &request.objects {
        if object.path.is_root() || object.bytes.len() > MAX_RECORD_BYTES {
            return Err(TransactionFailure::InvalidInput(
                "immutable object boundary",
            ));
        }
        if !paths.insert(object.path.as_bytes()) {
            return Err(TransactionFailure::InvalidInput(
                "duplicate immutable object path",
            ));
        }
    }
    Ok(())
}

fn validate_intent(intent: &OperationIntent) -> Result<(), &'static str> {
    if intent.operation.is_empty() || intent.operation.len() > MAX_ID_BYTES {
        return Err("operation identifier boundary");
    }
    if intent.request_id.is_empty() || intent.request_id.len() > MAX_ID_BYTES {
        return Err("request identifier boundary");
    }
    if intent.actor.is_empty() || intent.actor.len() > MAX_ID_BYTES {
        return Err("actor boundary");
    }
    if intent.subject.is_empty() || intent.subject.len() > MAX_RECORD_BYTES {
        return Err("subject boundary");
    }
    Ok(())
}

fn validate_commit(commit: &CommitInput) -> Result<(), &'static str> {
    if commit.state.is_empty() || commit.state.len() > MAX_RECORD_BYTES {
        return Err("state boundary");
    }
    if commit.result.is_empty() || commit.result.len() > MAX_RECORD_BYTES {
        return Err("result boundary");
    }
    if commit.audit.is_empty() || commit.audit.len() > MAX_RECORD_BYTES {
        return Err("mandatory audit boundary");
    }
    if commit.outbox.len() > crate::MAX_OUTBOX_ITEMS {
        return Err("outbox count boundary");
    }
    let mut total = 0usize;
    for row in &commit.outbox {
        if row.is_empty() || row.len() > MAX_RECORD_BYTES {
            return Err("outbox row boundary");
        }
        total = total
            .checked_add(row.len())
            .ok_or("outbox aggregate boundary")?;
        if total > MAX_RECORD_BYTES {
            return Err("outbox aggregate boundary");
        }
    }
    if commit.quota.len() > MAX_QUOTA_CHARGES {
        return Err("quota charge count boundary");
    }
    let mut resources = BTreeSet::new();
    for charge in &commit.quota {
        if charge.resource.is_empty()
            || charge.resource.len() > MAX_ID_BYTES
            || charge.amount == 0
            || charge.limit < charge.amount
        {
            return Err("quota charge boundary");
        }
        if !resources.insert(charge.resource.as_slice()) {
            return Err("duplicate quota resource");
        }
    }
    if let Some(entry) = &commit.journal_entry {
        if entry.is_empty() || entry.len() > MAX_RECORD_BYTES {
            return Err("journal entry boundary");
        }
    }
    if !commit.journal_backfill.is_empty() {
        if commit.journal_entry.is_none() {
            return Err("journal backfill requires journal entry");
        }
        if (commit.journal_backfill.len() as u64) > commit.expected_revision {
            return Err("journal backfill revision boundary");
        }
        for entry in &commit.journal_backfill {
            if entry.is_empty() || entry.len() > MAX_RECORD_BYTES {
                return Err("journal backfill entry boundary");
            }
        }
    }
    Ok(())
}

#[cfg(any(feature = "postgres", test))]
fn put_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    out.extend_from_slice(bytes);
}

#[cfg(any(feature = "postgres", test))]
fn digest_sequence(tag: &[u8], rows: &[Vec<u8>]) -> [u8; 48] {
    let mut preimage = tag.to_vec();
    preimage.extend_from_slice(&(rows.len() as u64).to_be_bytes());
    for row in rows {
        put_len_prefixed(&mut preimage, row);
    }
    sha384(&preimage)
}

#[cfg(feature = "postgres")]
#[derive(Debug, Clone)]
struct InsertedRecordIds {
    audit_id: i64,
    outbox_ids: Vec<i64>,
}

#[cfg(any(feature = "postgres", test))]
#[derive(Debug, Clone)]
struct QuotaApplication {
    resource: Vec<u8>,
    amount: u64,
    limit: u64,
    before: u64,
    after: u64,
}

#[cfg(any(feature = "postgres", test))]
fn quota_digest(applications: &[QuotaApplication]) -> [u8; 48] {
    let mut preimage = b"pqvcs/hosted-store/tx-quota/v1\0".to_vec();
    preimage.extend_from_slice(&(applications.len() as u64).to_be_bytes());
    for application in applications {
        put_len_prefixed(&mut preimage, &application.resource);
        preimage.extend_from_slice(&application.amount.to_be_bytes());
        preimage.extend_from_slice(&application.limit.to_be_bytes());
        preimage.extend_from_slice(&application.before.to_be_bytes());
        preimage.extend_from_slice(&application.after.to_be_bytes());
    }
    sha384(&preimage)
}

#[cfg(any(feature = "postgres", test))]
fn objects_digest(objects: &[ImmutableObject]) -> [u8; 48] {
    let mut ordered = objects.iter().collect::<Vec<_>>();
    ordered.sort_by_key(|object| object.path.as_bytes());
    let mut preimage = b"pqvcs/hosted-store/tx-objects/v1\0".to_vec();
    preimage.extend_from_slice(&(ordered.len() as u64).to_be_bytes());
    for object in ordered {
        put_len_prefixed(&mut preimage, &object.path.as_bytes());
        preimage.extend_from_slice(&sha384(&object.bytes));
    }
    sha384(&preimage)
}

#[cfg(any(feature = "postgres", test))]
fn receipt_for(
    intent: &OperationIntent,
    objects: &[ImmutableObject],
    revision: u64,
    fence: FenceToken,
    commit: &CommitInput,
    applications: &[QuotaApplication],
) -> FencedCommitReceipt {
    let state_digest = sha384(&commit.state);
    let audit_digest = sha384(&commit.audit);
    let outbox_digest = digest_sequence(b"pqvcs/hosted-store/tx-outbox/v1\0", &commit.outbox);
    let quota_digest = quota_digest(applications);
    let objects_digest = objects_digest(objects);
    let mut preimage = b"pqvcs/hosted-store/tx-effect/v1\0".to_vec();
    for field in [
        &intent.operation,
        &intent.request_id,
        &intent.subject,
        &intent.actor,
    ] {
        put_len_prefixed(&mut preimage, field);
    }
    preimage.extend_from_slice(&intent.request_digest);
    preimage.extend_from_slice(&revision.to_be_bytes());
    preimage.extend_from_slice(&fence.get().to_be_bytes());
    for digest in [
        &objects_digest,
        &state_digest,
        &audit_digest,
        &outbox_digest,
        &quota_digest,
    ] {
        preimage.extend_from_slice(digest);
    }
    put_len_prefixed(&mut preimage, &commit.result);
    if let Some(entry) = &commit.journal_entry {
        preimage.extend_from_slice(b"pqvcs/hosted-store/tx-journal/v1\0");
        preimage.extend_from_slice(&sha384(entry));
    }
    let effect_digest = sha384(&preimage);
    FencedCommitReceipt {
        revision,
        fence,
        result: commit.result.clone(),
        state_digest,
        audit_digest,
        outbox_digest,
        quota_digest,
        effect_digest,
    }
}

#[cfg(any(feature = "postgres", test))]
fn storage_quota_exceeded() -> StorageFailure {
    StorageFailure::Backend(BackendError::with_detail(
        BackendErrorKind::CapacityExceeded,
        "transaction quota exceeded",
    ))
}

#[cfg(feature = "postgres")]
fn i64_exact(value: u64) -> Result<i64, StorageFailure> {
    i64::try_from(value).map_err(|_| StorageFailure::BoundsExceeded)
}

#[cfg(feature = "postgres")]
fn u64_exact(value: i64) -> Result<u64, StorageFailure> {
    u64::try_from(value).map_err(|_| CORRUPT)
}

#[cfg(feature = "postgres")]
fn array48(bytes: &[u8]) -> Result<[u8; 48], StorageFailure> {
    bytes.try_into().map_err(|_| CORRUPT)
}

#[cfg(feature = "postgres")]
fn lock_scope(tx: &mut DurableTx<'_>, scope: &[u8; 48]) -> Result<(), StorageFailure> {
    let lock = i64::from_be_bytes(scope[..8].try_into().map_err(|_| CORRUPT)?);
    tx.execute("SELECT pg_advisory_xact_lock($1)", &[&lock])?;
    Ok(())
}

#[cfg(any(feature = "postgres", test))]
fn validate_intent_store(intent: &OperationIntent) -> Result<(), StorageFailure> {
    check_id(&intent.operation)?;
    check_id(&intent.request_id)?;
    check_id(&intent.actor)?;
    check_record(&intent.subject)
}

#[cfg(any(feature = "postgres", test))]
fn validate_commit_store(commit: &CommitInput) -> Result<(), StorageFailure> {
    check_record(&commit.state)?;
    check_record(&commit.result)?;
    check_record(&commit.audit)?;
    check_outbox(&commit.outbox)?;
    if commit.quota.len() > MAX_QUOTA_CHARGES {
        return Err(StorageFailure::BoundsExceeded);
    }
    let mut resources = BTreeSet::new();
    for charge in &commit.quota {
        check_id(&charge.resource)?;
        if charge.amount == 0 || charge.limit < charge.amount {
            return Err(StorageFailure::BoundsExceeded);
        }
        if !resources.insert(charge.resource.as_slice()) {
            return Err(StorageFailure::BoundsExceeded);
        }
    }
    if let Some(entry) = &commit.journal_entry {
        check_record(entry)?;
    }
    if !commit.journal_backfill.is_empty() {
        if commit.journal_entry.is_none()
            || (commit.journal_backfill.len() as u64) > commit.expected_revision
        {
            return Err(StorageFailure::BoundsExceeded);
        }
        for entry in &commit.journal_backfill {
            check_record(entry)?;
        }
    }
    Ok(())
}

#[cfg(any(feature = "postgres", test))]
fn validate_objects_store(
    objects: &[ImmutableObject],
    max_object_bytes: usize,
) -> Result<(), StorageFailure> {
    if objects.len() > MAX_TRANSACTION_OBJECTS {
        return Err(StorageFailure::BoundsExceeded);
    }
    let mut paths = BTreeSet::new();
    for object in objects {
        check_file(&object.path)?;
        if object.bytes.len() > max_object_bytes {
            return Err(StorageFailure::BoundsExceeded);
        }
        if !paths.insert(object.path.as_bytes()) {
            return Err(StorageFailure::AlreadyExists);
        }
    }
    Ok(())
}

#[cfg(feature = "postgres")]
fn check_state_coordinates_tx(
    tx: &mut DurableTx<'_>,
    scope: &[u8; 48],
    subject: &[u8],
    expected_revision: u64,
    expected_fence: FenceToken,
) -> Result<bool, StorageFailure> {
    let row = tx.query_opt(
        "SELECT revision,fence FROM pqvcs_hosted_store.state WHERE scope_key=$1 AND subject=$2 FOR UPDATE",
        &[&&scope[..], &subject],
    )?;
    let Some(row) = row else {
        if expected_revision != 0 {
            return Err(StorageFailure::GenerationMismatch {
                expected: expected_revision,
                actual: 0,
            });
        }
        if expected_fence.get() != 0 {
            return Err(StorageFailure::FenceMismatch {
                expected: expected_fence.get(),
                actual: 0,
            });
        }
        return Ok(false);
    };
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
    Ok(true)
}

#[cfg(feature = "postgres")]
fn check_quota_available_tx(
    tx: &mut DurableTx<'_>,
    scope: &[u8; 48],
    subject: &[u8],
    charges: &[QuotaCharge],
) -> Result<Vec<QuotaApplication>, StorageFailure> {
    if charges.is_empty() {
        return Ok(Vec::new());
    }
    let mut ordered = charges.to_vec();
    ordered.sort_by(|left, right| left.resource.cmp(&right.resource));
    let resources: Vec<&[u8]> = ordered
        .iter()
        .map(|charge| charge.resource.as_slice())
        .collect();
    let rows = tx.query(
        "SELECT resource,used FROM pqvcs_hosted_store.tx_quota WHERE scope_key=$1 AND subject=$2 AND resource=ANY($3::bytea[]) ORDER BY resource FOR UPDATE",
        &[&&scope[..], &subject, &resources],
    )?;
    let mut existing = BTreeMap::new();
    for row in rows {
        let resource: Vec<u8> = row.get(0);
        let used = u64_exact(row.get::<_, i64>(1))?;
        existing.insert(resource, used);
    }
    let mut applications = Vec::with_capacity(ordered.len());
    for charge in ordered {
        let before = existing.get(&charge.resource).copied().unwrap_or(0);
        let after = before
            .checked_add(charge.amount)
            .ok_or(StorageFailure::BoundsExceeded)?;
        if after > charge.limit {
            return Err(storage_quota_exceeded());
        }
        applications.push(QuotaApplication {
            resource: charge.resource,
            amount: charge.amount,
            limit: charge.limit,
            before,
            after,
        });
    }
    Ok(applications)
}

#[cfg(feature = "postgres")]
impl PgHostedStore {
    fn committed_row_to_receipt(
        row: &postgres::Row,
        result_offset: usize,
    ) -> Result<FencedCommitReceipt, StorageFailure> {
        let result: Vec<u8> = row
            .get::<_, Option<Vec<u8>>>(result_offset)
            .ok_or(CORRUPT)?;
        let revision = u64_exact(
            row.get::<_, Option<i64>>(result_offset + 1)
                .ok_or(CORRUPT)?,
        )?;
        let fence = u64_exact(
            row.get::<_, Option<i64>>(result_offset + 2)
                .ok_or(CORRUPT)?,
        )?;
        Ok(FencedCommitReceipt {
            revision,
            fence: FenceToken::new(fence),
            result,
            state_digest: array48(&row.get::<_, Vec<u8>>(result_offset + 3))?,
            audit_digest: array48(&row.get::<_, Vec<u8>>(result_offset + 4))?,
            outbox_digest: array48(&row.get::<_, Vec<u8>>(result_offset + 5))?,
            quota_digest: array48(&row.get::<_, Vec<u8>>(result_offset + 6))?,
            effect_digest: array48(&row.get::<_, Vec<u8>>(result_offset + 7))?,
        })
    }

    fn reread_committed_operation(
        &self,
        intent: &OperationIntent,
        objects: &[ImmutableObject],
        commit: &CommitInput,
        receipt: &FencedCommitReceipt,
        applications: &[QuotaApplication],
        inserted_ids: &InsertedRecordIds,
    ) -> Result<(), StorageFailure> {
        let mut fresh = self.checkout()?;
        let row = fresh.query_one(
            "SELECT status,result,revision,fence,state_digest,audit_digest,outbox_digest,quota_digest,effect_digest FROM pqvcs_hosted_store.tx_intents WHERE scope_key=$1 AND operation=$2 AND request_id=$3",
            &[&&self.scope_key[..], &intent.operation, &intent.request_id],
        )?;
        if row.get::<_, i16>(0) != 1 || Self::committed_row_to_receipt(&row, 1)? != *receipt {
            return Err(CORRUPT);
        }
        let state_row = fresh.query_one(
            "SELECT revision,fence,state FROM pqvcs_hosted_store.state WHERE scope_key=$1 AND subject=$2",
            &[&&self.scope_key[..], &intent.subject],
        )?;
        if decode_u64(&state_row.get::<_, Vec<u8>>(0))? != receipt.revision
            || decode_u64(&state_row.get::<_, Vec<u8>>(1))? != receipt.fence.get()
            || state_row.get::<_, Vec<u8>>(2) != commit.state
        {
            return Err(CORRUPT);
        }
        if let Some(entry) = &commit.journal_entry {
            let seq_bytes = receipt.revision.to_be_bytes();
            let journal_row = fresh
                .query_opt(
                    "SELECT payload FROM pqvcs_hosted_store.journal WHERE scope_key=$1 AND subject=$2 AND sequence=$3",
                    &[&&self.scope_key[..], &intent.subject, &&seq_bytes[..]],
                )?
                .ok_or(CORRUPT)?;
            let stored_entry: Vec<u8> = journal_row.get(0);
            if stored_entry != *entry {
                return Err(CORRUPT);
            }
        }
        if !commit.journal_backfill.is_empty() {
            let sequences: Vec<Vec<u8>> = (1..=commit.journal_backfill.len() as u64)
                .map(|seq| seq.to_be_bytes().to_vec())
                .collect();
            let rows = fresh.query(
                "SELECT sequence,payload FROM pqvcs_hosted_store.journal WHERE scope_key=$1 AND subject=$2 AND sequence=ANY($3::bytea[])",
                &[&&self.scope_key[..], &intent.subject, &sequences],
            )?;
            let mut stored_backfill = BTreeMap::new();
            for row in rows {
                stored_backfill.insert(
                    decode_u64(&row.get::<_, Vec<u8>>(0))?,
                    row.get::<_, Vec<u8>>(1),
                );
            }
            if stored_backfill.len() != commit.journal_backfill.len() {
                return Err(CORRUPT);
            }
            for (index, expected) in commit.journal_backfill.iter().enumerate() {
                let seq = (index as u64) + 1;
                if stored_backfill.get(&seq) != Some(expected) {
                    return Err(CORRUPT);
                }
            }
        }
        if !objects.is_empty() {
            let paths: Vec<Vec<u8>> = objects
                .iter()
                .map(|object| object.path.as_bytes())
                .collect();
            let rows = fresh.query(
                "SELECT o.path,c.body FROM pqvcs_hosted_store.objects o JOIN pqvcs_hosted_store.chunks c ON c.scope_key=o.scope_key AND c.digest=o.digest WHERE o.scope_key=$1 AND o.path=ANY($2::bytea[])",
                &[&&self.scope_key[..], &paths],
            )?;
            let mut stored_objects = BTreeMap::new();
            for row in rows {
                stored_objects.insert(row.get::<_, Vec<u8>>(0), row.get::<_, Vec<u8>>(1));
            }
            if stored_objects.len() != objects.len() {
                return Err(CORRUPT);
            }
            for object in objects {
                let path_bytes = object.path.as_bytes();
                if stored_objects.get(&path_bytes).map(Vec::as_slice)
                    != Some(object.bytes.as_slice())
                {
                    return Err(CORRUPT);
                }
            }
        }
        if !applications.is_empty() {
            let resources: Vec<&[u8]> = applications
                .iter()
                .map(|application| application.resource.as_slice())
                .collect();
            let rows = fresh.query(
                "SELECT resource,used FROM pqvcs_hosted_store.tx_quota WHERE scope_key=$1 AND subject=$2 AND resource=ANY($3::bytea[])",
                &[&&self.scope_key[..], &intent.subject, &resources],
            )?;
            let mut stored_quota = BTreeMap::new();
            for row in rows {
                let resource: Vec<u8> = row.get(0);
                let used = u64_exact(row.get::<_, i64>(1))?;
                stored_quota.insert(resource, used);
            }
            if stored_quota.len() != applications.len() {
                return Err(CORRUPT);
            }
            for application in applications {
                if stored_quota.get(&application.resource).copied() != Some(application.after) {
                    return Err(CORRUPT);
                }
            }
        }
        let audit_payload: Vec<u8> = fresh
            .query_one(
                "SELECT payload FROM pqvcs_hosted_store.audit WHERE scope_key=$1 AND audit_id=$2",
                &[&&self.scope_key[..], &inserted_ids.audit_id],
            )?
            .get(0);
        if audit_payload != commit.audit {
            return Err(CORRUPT);
        }
        if inserted_ids.outbox_ids.len() != commit.outbox.len() {
            return Err(CORRUPT);
        }
        if !inserted_ids.outbox_ids.is_empty() {
            let rows = fresh.query(
                "SELECT outbox_id,payload FROM pqvcs_hosted_store.outbox WHERE scope_key=$1 AND outbox_id=ANY($2::bigint[])",
                &[&&self.scope_key[..], &inserted_ids.outbox_ids],
            )?;
            let mut stored_outbox = BTreeMap::new();
            for row in rows {
                stored_outbox.insert(row.get::<_, i64>(0), row.get::<_, Vec<u8>>(1));
            }
            if stored_outbox.len() != inserted_ids.outbox_ids.len() {
                return Err(CORRUPT);
            }
            for (id, expected) in inserted_ids.outbox_ids.iter().zip(&commit.outbox) {
                if stored_outbox.get(id) != Some(expected) {
                    return Err(CORRUPT);
                }
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn stage_commit_in_tx(
        tx: &mut DurableTx<'_>,
        scope_key: &[u8; 48],
        intent: &OperationIntent,
        objects: &[ImmutableObject],
        commit: &CommitInput,
        next_revision: u64,
    ) -> Result<
        (
            FencedCommitReceipt,
            Vec<QuotaApplication>,
            InsertedRecordIds,
        ),
        StorageFailure,
    > {
        if !objects.is_empty() {
            let paths: Vec<Vec<u8>> = objects
                .iter()
                .map(|object| object.path.as_bytes())
                .collect();
            let rows = tx.query(
                "SELECT o.path,c.body FROM pqvcs_hosted_store.objects o JOIN pqvcs_hosted_store.chunks c ON c.scope_key=o.scope_key AND c.digest=o.digest WHERE o.scope_key=$1 AND o.path=ANY($2::bytea[]) ORDER BY o.path FOR UPDATE OF o",
                &[&&scope_key[..], &paths],
            )?;
            let mut stored_objects = BTreeMap::new();
            for row in rows {
                stored_objects.insert(row.get::<_, Vec<u8>>(0), row.get::<_, Vec<u8>>(1));
            }
            for object in objects {
                let path_bytes = object.path.as_bytes();
                let stored = stored_objects
                    .get(&path_bytes)
                    .ok_or(StorageFailure::NotFound)?;
                if stored != &object.bytes {
                    return Err(CORRUPT);
                }
            }
        }

        let state_exists = check_state_coordinates_tx(
            tx,
            scope_key,
            &intent.subject,
            commit.expected_revision,
            commit.expected_fence,
        )?;

        let applications = check_quota_available_tx(tx, scope_key, &intent.subject, &commit.quota)?;
        if !applications.is_empty() {
            let mut resources = Vec::with_capacity(applications.len());
            let mut afters = Vec::with_capacity(applications.len());
            for application in &applications {
                resources.push(application.resource.as_slice());
                afters.push(i64_exact(application.after)?);
            }
            tx.execute(
                "INSERT INTO pqvcs_hosted_store.tx_quota(scope_key,subject,resource,used) \
                 SELECT $1,$2,u.resource,u.used \
                 FROM unnest($3::bytea[],$4::bigint[]) AS u(resource,used) \
                 ON CONFLICT(scope_key,subject,resource) DO UPDATE SET used=EXCLUDED.used",
                &[&&scope_key[..], &intent.subject, &resources, &afters],
            )?;
        }

        let fence = fresh_fence(tx)?;
        let receipt = receipt_for(
            intent,
            objects,
            next_revision,
            FenceToken::new(fence),
            commit,
            &applications,
        );
        if state_exists {
            let changed = tx.execute(
                "UPDATE pqvcs_hosted_store.state SET revision=$3,fence=$4,state=$5 WHERE scope_key=$1 AND subject=$2",
                &[
                    &&scope_key[..],
                    &intent.subject,
                    &&next_revision.to_be_bytes()[..],
                    &&fence.to_be_bytes()[..],
                    &commit.state,
                ],
            )?;
            if changed != 1 {
                return Err(CORRUPT);
            }
        } else {
            tx.execute(
                "INSERT INTO pqvcs_hosted_store.state(scope_key,subject,revision,fence,state) VALUES($1,$2,$3,$4,$5)",
                &[
                    &&scope_key[..],
                    &intent.subject,
                    &&next_revision.to_be_bytes()[..],
                    &&fence.to_be_bytes()[..],
                    &commit.state,
                ],
            )?;
        }
        if !commit.journal_backfill.is_empty() {
            let sequences: Vec<Vec<u8>> = (1..=commit.journal_backfill.len() as u64)
                .map(|seq| seq.to_be_bytes().to_vec())
                .collect();
            let inserted = tx.execute(
                "INSERT INTO pqvcs_hosted_store.journal(scope_key,subject,sequence,payload) \
                 SELECT $1,$2,u.sequence,u.payload \
                 FROM unnest($3::bytea[],$4::bytea[]) AS u(sequence,payload)",
                &[
                    &&scope_key[..],
                    &intent.subject,
                    &sequences,
                    &commit.journal_backfill,
                ],
            )?;
            if inserted as usize != commit.journal_backfill.len() {
                return Err(CORRUPT);
            }
        }
        if let Some(entry) = &commit.journal_entry {
            let inserted = tx.execute(
                "INSERT INTO pqvcs_hosted_store.journal(scope_key,subject,sequence,payload) VALUES($1,$2,$3,$4)",
                &[
                    &&scope_key[..],
                    &intent.subject,
                    &&next_revision.to_be_bytes()[..],
                    entry,
                ],
            )?;
            if inserted != 1 {
                return Err(CORRUPT);
            }
        }

        let revision_i64 = i64_exact(next_revision)?;
        let fence_i64 = i64_exact(fence)?;
        let changed = tx.execute(
            "UPDATE pqvcs_hosted_store.tx_intents SET status=1,result=$4,revision=$5,fence=$6,state_digest=$7,audit_digest=$8,outbox_digest=$9,quota_digest=$10,effect_digest=$11 WHERE scope_key=$1 AND operation=$2 AND request_id=$3 AND status=0",
            &[
                &&scope_key[..],
                &intent.operation,
                &intent.request_id,
                &commit.result,
                &revision_i64,
                &fence_i64,
                &&receipt.state_digest[..],
                &&receipt.audit_digest[..],
                &&receipt.outbox_digest[..],
                &&receipt.quota_digest[..],
                &&receipt.effect_digest[..],
            ],
        )?;
        if changed != 1 {
            return Err(CORRUPT);
        }
        let audit_id: i64 = tx
            .query_one(
                "INSERT INTO pqvcs_hosted_store.audit(scope_key,subject,payload) VALUES($1,$2,$3) RETURNING audit_id",
                &[&&scope_key[..], &intent.subject, &commit.audit],
            )?
            .get(0);
        let outbox_ids = if commit.outbox.is_empty() {
            Vec::new()
        } else {
            let rows = tx.query(
                "INSERT INTO pqvcs_hosted_store.outbox(scope_key,subject,payload) \
                 SELECT $1,$2,u.payload \
                 FROM unnest($3::bytea[]) WITH ORDINALITY AS u(payload,ord) \
                 ORDER BY u.ord \
                 RETURNING outbox_id",
                &[&&scope_key[..], &intent.subject, &commit.outbox],
            )?;
            let ids: Vec<i64> = rows.into_iter().map(|row| row.get(0)).collect();
            if ids.len() != commit.outbox.len() {
                return Err(CORRUPT);
            }
            ids
        };
        Ok((
            receipt,
            applications,
            InsertedRecordIds {
                audit_id,
                outbox_ids,
            },
        ))
    }
}

#[cfg(feature = "postgres")]
impl FencedTransactionStore for PgHostedStore {
    fn resolve_operation(
        &mut self,
        operation: &[u8],
        request_id: &[u8],
    ) -> Result<FencedResolution, StorageFailure> {
        check_id(operation)?;
        check_id(request_id)?;
        let mut fresh = self.checkout()?;
        let row = fresh.query_opt(
            "SELECT request_digest,subject,actor,reservation_fence,status,result,revision,fence,state_digest,audit_digest,outbox_digest,quota_digest,effect_digest FROM pqvcs_hosted_store.tx_intents WHERE scope_key=$1 AND operation=$2 AND request_id=$3",
            &[&&self.scope_key[..], &operation, &request_id],
        )?;
        let Some(row) = row else {
            return Ok(FencedResolution::Absent);
        };
        let intent = OperationIntent {
            operation: operation.to_vec(),
            request_id: request_id.to_vec(),
            subject: row.get(1),
            actor: row.get(2),
            request_digest: array48(&row.get::<_, Vec<u8>>(0))?,
        };
        match row.get::<_, i16>(4) {
            0 => Ok(FencedResolution::Pending {
                intent,
                reservation_fence: u64_exact(row.get::<_, i64>(3))?,
            }),
            1 => {
                let receipt = Self::committed_row_to_receipt(&row, 5)?;
                Ok(FencedResolution::Committed {
                    intent,
                    receipt: Box::new(receipt),
                })
            }
            _ => Err(CORRUPT),
        }
    }

    fn reserve_operation(
        &mut self,
        intent: &OperationIntent,
        commit: &CommitInput,
    ) -> Result<(), StorageFailure> {
        validate_intent_store(intent)?;
        validate_commit_store(commit)?;
        let mut client = self.checkout()?;
        let mut tx = client.begin_durable(self.config.statement_timeout)?;
        lock_scope(&mut tx, &self.scope_key)?;
        let ttl_ms = i64::try_from(self.config.pending_reservation_ttl.as_millis())
            .unwrap_or(i64::MAX)
            .max(1);
        tx.execute(
            "DELETE FROM pqvcs_hosted_store.tx_intents WHERE scope_key=$1 AND operation=$2 AND subject=$3 AND status=0 AND request_id<>$4 AND reserved_at <= now() - ($5::bigint * interval '1 millisecond')",
            &[
                &&self.scope_key[..],
                &intent.operation,
                &intent.subject,
                &intent.request_id,
                &ttl_ms,
            ],
        )?;
        let reservation_fence = crate::fresh_fence(&mut tx)?;
        let reservation_i64 = i64_exact(reservation_fence)?;
        let inserted = tx.execute(
            "INSERT INTO pqvcs_hosted_store.tx_intents(scope_key,operation,request_id,subject,actor,request_digest,reservation_fence,reserved_at,status) VALUES($1,$2,$3,$4,$5,$6,$7,now(),0) ON CONFLICT(scope_key,operation,request_id) DO NOTHING",
            &[
                &&self.scope_key[..],
                &intent.operation,
                &intent.request_id,
                &intent.subject,
                &intent.actor,
                &&intent.request_digest[..],
                &reservation_i64,
            ],
        )?;
        let mut already_committed = false;
        if inserted == 0 {
            let row = tx
                .query_opt(
                    "SELECT subject,actor,request_digest,status FROM pqvcs_hosted_store.tx_intents WHERE scope_key=$1 AND operation=$2 AND request_id=$3 FOR UPDATE",
                    &[&&self.scope_key[..], &intent.operation, &intent.request_id],
                )?
                .ok_or(StorageFailure::AlreadyExists)?;
            if row.get::<_, Vec<u8>>(0) != intent.subject
                || row.get::<_, Vec<u8>>(1) != intent.actor
                || row.get::<_, Vec<u8>>(2).as_slice() != intent.request_digest
            {
                return Err(StorageFailure::AlreadyExists);
            }
            already_committed = match row.get::<_, i16>(3) {
                0 => {
                    tx.execute(
                        "UPDATE pqvcs_hosted_store.tx_intents SET reserved_at=now() WHERE scope_key=$1 AND operation=$2 AND request_id=$3 AND status=0",
                        &[&&self.scope_key[..], &intent.operation, &intent.request_id],
                    )?;
                    false
                }
                1 => true,
                _ => return Err(CORRUPT),
            };
        }
        if !already_committed {
            check_state_coordinates_tx(
                &mut tx,
                &self.scope_key,
                &intent.subject,
                commit.expected_revision,
                commit.expected_fence,
            )?;
            check_quota_available_tx(&mut tx, &self.scope_key, &intent.subject, &commit.quota)?;
        }
        tx.commit()?;
        let _hold = self.hold_for_independent_verification(client);
        match self.resolve_operation(&intent.operation, &intent.request_id)? {
            FencedResolution::Pending { intent: stored, .. }
            | FencedResolution::Committed { intent: stored, .. }
                if stored == *intent =>
            {
                Ok(())
            }
            _ => Err(CORRUPT),
        }
    }

    fn write_no_replace(
        &mut self,
        path: &StoragePath,
        bytes: &[u8],
    ) -> Result<ImmutableWriteReceipt, StorageFailure> {
        check_file(path)?;
        if bytes.len() > self.config.max_object_bytes {
            return Err(StorageFailure::BoundsExceeded);
        }
        let digest = sha384(bytes);
        match self.publish_bytes(
            path,
            bytes,
            pqvcs_server_foundation::storage::PublishMode::NoReplace,
        ) {
            Ok(receipt) => Ok(ImmutableWriteReceipt {
                digest,
                generation: receipt.generation,
                fence: receipt.fence,
                existed: false,
            }),
            Err(StorageFailure::AlreadyExists) => {
                let mut fresh = self.checkout()?;
                let (stored, metadata) = self.read_object(&mut fresh, path)?;
                if stored != bytes {
                    Err(StorageFailure::AlreadyExists)
                } else {
                    Ok(ImmutableWriteReceipt {
                        digest,
                        generation: metadata.generation,
                        fence: metadata.fence,
                        existed: true,
                    })
                }
            }
            Err(error) => Err(error),
        }
    }

    fn delete_no_replace(
        &mut self,
        path: &StoragePath,
        generation: u64,
        fence: FenceToken,
    ) -> Result<(), StorageFailure> {
        check_file(path)?;
        let path_bytes = path.as_bytes();
        let mut client = self.checkout()?;
        let mut tx = client.begin_durable(self.config.statement_timeout)?;
        let row = tx
            .query_opt(
                "SELECT generation,fence FROM pqvcs_hosted_store.objects WHERE scope_key=$1 AND path=$2 FOR UPDATE",
                &[&&self.scope_key[..], &path_bytes],
            )?
            .ok_or(StorageFailure::NotFound)?;
        let actual_generation = decode_u64(&row.get::<_, Vec<u8>>(0))?;
        let actual_fence = decode_u64(&row.get::<_, Vec<u8>>(1))?;
        if actual_generation != generation {
            return Err(StorageFailure::GenerationMismatch {
                expected: generation,
                actual: actual_generation,
            });
        }
        if actual_fence != fence.get() {
            return Err(StorageFailure::FenceMismatch {
                expected: fence.get(),
                actual: actual_fence,
            });
        }
        let deleted = tx.execute(
            "DELETE FROM pqvcs_hosted_store.objects WHERE scope_key=$1 AND path=$2 AND generation=$3 AND fence=$4",
            &[
                &&self.scope_key[..],
                &path_bytes,
                &&generation.to_be_bytes()[..],
                &&fence.get().to_be_bytes()[..],
            ],
        )?;
        if deleted != 1 {
            return Err(CORRUPT);
        }
        tx.commit()?;
        let (_held, mut fresh) = self.checkout_verification(client)?;
        match self.read_object(&mut fresh, path) {
            Err(StorageFailure::NotFound) => Ok(()),
            Err(error) => Err(error),
            Ok(_) => Err(CORRUPT),
        }
    }

    fn commit_operation(
        &mut self,
        intent: &OperationIntent,
        objects: &[ImmutableObject],
        commit: &CommitInput,
    ) -> Result<FencedCommitReceipt, StorageFailure> {
        validate_intent_store(intent)?;
        validate_commit_store(commit)?;
        validate_objects_store(objects, self.config.max_object_bytes)?;
        let next_revision = commit
            .expected_revision
            .checked_add(1)
            .ok_or(StorageFailure::BoundsExceeded)?;
        let mut client = self.checkout()?;
        let mut tx = client.begin_durable(self.config.statement_timeout)?;
        lock_scope(&mut tx, &self.scope_key)?;
        let pending = tx
            .query_opt(
                "SELECT subject,actor,request_digest,status,reservation_fence FROM pqvcs_hosted_store.tx_intents WHERE scope_key=$1 AND operation=$2 AND request_id=$3 FOR UPDATE",
                &[&&self.scope_key[..], &intent.operation, &intent.request_id],
            )?
            .ok_or(StorageFailure::NotFound)?;
        if pending.get::<_, Vec<u8>>(0) != intent.subject
            || pending.get::<_, Vec<u8>>(1) != intent.actor
            || pending.get::<_, Vec<u8>>(2).as_slice() != intent.request_digest
        {
            return Err(StorageFailure::AlreadyExists);
        }
        if pending.get::<_, i16>(3) != 0 {
            return Err(StorageFailure::AlreadyExists);
        }
        let reservation_fence = u64_exact(pending.get::<_, i64>(4))?;

        let staged = Self::stage_commit_in_tx(
            &mut tx,
            &self.scope_key,
            intent,
            objects,
            commit,
            next_revision,
        );
        let (receipt, applications, inserted_ids) = match staged {
            Ok(staged) => staged,
            Err(error) => {
                drop(tx);
                drop(client);
                let _ = self.abort_pending_operation(
                    &intent.operation,
                    &intent.request_id,
                    reservation_fence,
                );
                return Err(error);
            }
        };
        tx.commit()?;
        let _hold = self.hold_for_independent_verification(client);
        self.reread_committed_operation(
            intent,
            objects,
            commit,
            &receipt,
            &applications,
            &inserted_ids,
        )?;
        Ok(receipt)
    }

    fn abort_pending_operation(
        &mut self,
        operation: &[u8],
        request_id: &[u8],
        reservation_fence: u64,
    ) -> Result<(), StorageFailure> {
        check_id(operation)?;
        check_id(request_id)?;
        if reservation_fence == 0 {
            return Err(StorageFailure::BoundsExceeded);
        }
        let fence_i64 = i64_exact(reservation_fence)?;
        let mut client = self.checkout()?;
        let mut tx = client.begin_durable(self.config.statement_timeout)?;
        lock_scope(&mut tx, &self.scope_key)?;
        tx.execute(
            "DELETE FROM pqvcs_hosted_store.tx_intents WHERE scope_key=$1 AND operation=$2 AND request_id=$3 AND status=0 AND reservation_fence=$4",
            &[&&self.scope_key[..], &operation, &request_id, &fence_i64],
        )?;
        tx.commit()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};

    fn unavailable() -> StorageFailure {
        StorageFailure::Backend(BackendError::new(BackendErrorKind::Unavailable))
    }

    fn key_parts(parts: &[&[u8]]) -> Vec<u8> {
        let mut out = Vec::new();
        for part in parts {
            put_len_prefixed(&mut out, part);
        }
        out
    }

    fn object_path(name: &str) -> StoragePath {
        StoragePath::parse(format!("tx/{name}").as_bytes()).expect("valid test path")
    }

    fn test_intent(operation: &str, request: &str, subject: &str, seed: u8) -> OperationIntent {
        OperationIntent {
            operation: operation.as_bytes().to_vec(),
            request_id: request.as_bytes().to_vec(),
            subject: subject.as_bytes().to_vec(),
            actor: format!("actor-{seed}").into_bytes(),
            request_digest: sha384(&[seed; 8]),
        }
    }

    fn test_commit(revision: u64, fence: u64, state: &[u8], result: &[u8]) -> CommitInput {
        CommitInput {
            expected_revision: revision,
            expected_fence: FenceToken::new(fence),
            state: state.to_vec(),
            result: result.to_vec(),
            audit: b"audit".to_vec(),
            outbox: vec![b"outbox-1".to_vec()],
            quota: Vec::new(),
            journal_entry: None,
            journal_backfill: Vec::new(),
        }
    }

    fn test_request(
        operation: &str,
        request: &str,
        subject: &str,
        seed: u8,
        revision: u64,
        fence: u64,
        state: &[u8],
    ) -> OperationRequest {
        OperationRequest {
            intent: test_intent(operation, request, subject, seed),
            objects: Vec::new(),
            commit: test_commit(revision, fence, state, b"result"),
        }
    }

    #[derive(Default)]
    struct MemoryStore {
        next_fence: u64,
        objects: BTreeMap<Vec<u8>, (Vec<u8>, u64, u64)>,
        intents: BTreeMap<Vec<u8>, MemoryIntent>,
        subjects: BTreeMap<Vec<u8>, Vec<u8>>,
        states: BTreeMap<Vec<u8>, (u64, u64, Vec<u8>)>,
        journal: BTreeMap<(Vec<u8>, u64), Vec<u8>>,
        quota: BTreeMap<Vec<u8>, u64>,
        audit: Vec<Vec<u8>>,
        outbox: Vec<Vec<u8>>,
        fail_after_commit: bool,
    }

    struct MemoryIntent {
        intent: OperationIntent,
        reservation_fence: u64,
        receipt: Option<FencedCommitReceipt>,
    }

    impl MemoryStore {
        fn allocate_fence(&mut self) -> u64 {
            self.next_fence += 1;
            self.next_fence
        }

        fn intent_key(operation: &[u8], request_id: &[u8]) -> Vec<u8> {
            key_parts(&[operation, request_id])
        }

        fn subject_key(operation: &[u8], subject: &[u8]) -> Vec<u8> {
            key_parts(&[operation, subject])
        }

        fn quota_key(subject: &[u8], resource: &[u8]) -> Vec<u8> {
            key_parts(&[subject, resource])
        }

        fn check_preconditions(
            &self,
            subject: &[u8],
            commit: &CommitInput,
        ) -> Result<Vec<QuotaApplication>, StorageFailure> {
            let current = self.states.get(subject);
            let actual_revision = current.map_or(0, |row| row.0);
            let actual_fence = current.map_or(0, |row| row.1);
            if actual_revision != commit.expected_revision {
                return Err(StorageFailure::GenerationMismatch {
                    expected: commit.expected_revision,
                    actual: actual_revision,
                });
            }
            if actual_fence != commit.expected_fence.get() {
                return Err(StorageFailure::FenceMismatch {
                    expected: commit.expected_fence.get(),
                    actual: actual_fence,
                });
            }
            let mut ordered_quota = commit.quota.clone();
            ordered_quota.sort_by(|left, right| left.resource.cmp(&right.resource));
            let mut applications = Vec::with_capacity(ordered_quota.len());
            for charge in ordered_quota {
                let before = self.quota_used(subject, &charge.resource);
                let after = before
                    .checked_add(charge.amount)
                    .ok_or(StorageFailure::BoundsExceeded)?;
                if after > charge.limit {
                    return Err(storage_quota_exceeded());
                }
                applications.push(QuotaApplication {
                    resource: charge.resource,
                    amount: charge.amount,
                    limit: charge.limit,
                    before,
                    after,
                });
            }
            Ok(applications)
        }

        fn audit_len(&self) -> usize {
            self.audit.len()
        }

        fn quota_used(&self, subject: &[u8], resource: &[u8]) -> u64 {
            self.quota
                .get(&Self::quota_key(subject, resource))
                .copied()
                .unwrap_or(0)
        }
    }

    impl FencedTransactionStore for MemoryStore {
        fn resolve_operation(
            &mut self,
            operation: &[u8],
            request_id: &[u8],
        ) -> Result<FencedResolution, StorageFailure> {
            let Some(row) = self.intents.get(&Self::intent_key(operation, request_id)) else {
                return Ok(FencedResolution::Absent);
            };
            Ok(if let Some(receipt) = &row.receipt {
                FencedResolution::Committed {
                    intent: row.intent.clone(),
                    receipt: Box::new(receipt.clone()),
                }
            } else {
                FencedResolution::Pending {
                    intent: row.intent.clone(),
                    reservation_fence: row.reservation_fence,
                }
            })
        }

        fn reserve_operation(
            &mut self,
            intent: &OperationIntent,
            commit: &CommitInput,
        ) -> Result<(), StorageFailure> {
            validate_intent_store(intent)?;
            validate_commit_store(commit)?;
            let key = Self::intent_key(&intent.operation, &intent.request_id);
            if let Some(existing) = self.intents.get(&key) {
                if existing.intent != *intent {
                    return Err(StorageFailure::AlreadyExists);
                }
                return if existing.receipt.is_some() {
                    Ok(())
                } else {
                    self.check_preconditions(&intent.subject, commit)
                        .map(|_| ())
                };
            }
            let subject_key = Self::subject_key(&intent.operation, &intent.subject);
            if self.subjects.contains_key(&subject_key) {
                return Err(StorageFailure::AlreadyExists);
            }
            self.check_preconditions(&intent.subject, commit)?;
            let reservation_fence = self.allocate_fence();
            self.subjects.insert(subject_key, key.clone());
            self.intents.insert(
                key,
                MemoryIntent {
                    intent: intent.clone(),
                    reservation_fence,
                    receipt: None,
                },
            );
            Ok(())
        }

        fn write_no_replace(
            &mut self,
            path: &StoragePath,
            bytes: &[u8],
        ) -> Result<ImmutableWriteReceipt, StorageFailure> {
            let key = path.as_bytes().to_vec();
            if let Some((stored, generation, fence)) = self.objects.get(&key) {
                if stored != bytes {
                    return Err(StorageFailure::AlreadyExists);
                }
                return Ok(ImmutableWriteReceipt {
                    digest: sha384(bytes),
                    generation: *generation,
                    fence: FenceToken::new(*fence),
                    existed: true,
                });
            }
            let fence = self.allocate_fence();
            self.objects.insert(key, (bytes.to_vec(), 0, fence));
            Ok(ImmutableWriteReceipt {
                digest: sha384(bytes),
                generation: 0,
                fence: FenceToken::new(fence),
                existed: false,
            })
        }

        fn delete_no_replace(
            &mut self,
            path: &StoragePath,
            generation: u64,
            fence: FenceToken,
        ) -> Result<(), StorageFailure> {
            let key = path.as_bytes().to_vec();
            let Some((_, actual_generation, actual_fence)) = self.objects.get(&key) else {
                return Err(StorageFailure::NotFound);
            };
            if *actual_generation != generation {
                return Err(StorageFailure::GenerationMismatch {
                    expected: generation,
                    actual: *actual_generation,
                });
            }
            if *actual_fence != fence.get() {
                return Err(StorageFailure::FenceMismatch {
                    expected: fence.get(),
                    actual: *actual_fence,
                });
            }
            self.objects.remove(&key);
            Ok(())
        }

        fn commit_operation(
            &mut self,
            intent: &OperationIntent,
            objects: &[ImmutableObject],
            commit: &CommitInput,
        ) -> Result<FencedCommitReceipt, StorageFailure> {
            validate_intent_store(intent)?;
            validate_commit_store(commit)?;
            validate_objects_store(objects, MAX_RECORD_BYTES)?;
            let key = Self::intent_key(&intent.operation, &intent.request_id);
            let Some(row) = self.intents.get(&key) else {
                return Err(StorageFailure::NotFound);
            };
            if row.intent != *intent || row.receipt.is_some() {
                return Err(StorageFailure::AlreadyExists);
            }
            for object in objects {
                let Some((stored, _, _)) = self.objects.get(&object.path.as_bytes()) else {
                    return Err(StorageFailure::NotFound);
                };
                if stored != &object.bytes {
                    return Err(CORRUPT);
                }
            }
            let applications = self.check_preconditions(&intent.subject, commit)?;

            let fence = self.allocate_fence();
            let revision = commit
                .expected_revision
                .checked_add(1)
                .ok_or(StorageFailure::BoundsExceeded)?;
            let receipt = receipt_for(
                intent,
                objects,
                revision,
                FenceToken::new(fence),
                commit,
                &applications,
            );
            for application in &applications {
                self.quota.insert(
                    Self::quota_key(&intent.subject, &application.resource),
                    application.after,
                );
            }
            self.states.insert(
                intent.subject.clone(),
                (revision, fence, commit.state.clone()),
            );
            for (idx, legacy_entry) in commit.journal_backfill.iter().enumerate() {
                self.journal.insert(
                    (intent.subject.clone(), (idx as u64) + 1),
                    legacy_entry.clone(),
                );
            }
            if let Some(entry) = &commit.journal_entry {
                self.journal
                    .insert((intent.subject.clone(), revision), entry.clone());
            }
            self.audit.push(commit.audit.clone());
            self.outbox.extend(commit.outbox.clone());
            self.subjects
                .remove(&Self::subject_key(&intent.operation, &intent.subject));
            self.intents.get_mut(&key).expect("intent checked").receipt = Some(receipt.clone());
            if self.fail_after_commit {
                self.fail_after_commit = false;
                return Err(unavailable());
            }
            Ok(receipt)
        }

        fn abort_pending_operation(
            &mut self,
            operation: &[u8],
            request_id: &[u8],
            reservation_fence: u64,
        ) -> Result<(), StorageFailure> {
            let key = Self::intent_key(operation, request_id);
            let should_remove = self.intents.get(&key).is_some_and(|row| {
                row.receipt.is_none() && row.reservation_fence == reservation_fence
            });
            if should_remove {
                if let Some(removed) = self.intents.remove(&key) {
                    self.subjects.remove(&Self::subject_key(
                        &removed.intent.operation,
                        &removed.intent.subject,
                    ));
                }
            }
            Ok(())
        }
    }

    #[derive(Default)]
    struct MemoryCoverage {
        cover_all: bool,
        covered: BTreeSet<[u8; 48]>,
    }

    impl TransactionCoverage for MemoryCoverage {
        fn covers_commit(&mut self, commit: &FencedCommitReceipt) -> Result<bool, StorageFailure> {
            Ok(self.cover_all || self.covered.contains(&commit.effect_digest))
        }
    }

    fn coordinator() -> TransactionCoordinator<MemoryStore, MemoryCoverage> {
        TransactionCoordinator::new(
            MemoryStore::default(),
            MemoryCoverage {
                cover_all: true,
                covered: BTreeSet::new(),
            },
        )
    }

    #[test]
    fn m8_transaction_commits_rereads_coverage_and_exact_retry_is_inert() {
        let mut coordinator = coordinator();
        let mut request = test_request("publish", "request-1", "subject", 1, 0, 0, b"state-1");
        request.objects.push(ImmutableObject {
            path: object_path("immutable"),
            bytes: b"immutable-bytes".to_vec(),
        });
        request.commit.quota.push(QuotaCharge {
            resource: b"objects".to_vec(),
            amount: 1,
            limit: 2,
        });
        let first = coordinator
            .execute(request.clone())
            .expect("covered first commit");
        assert_eq!(first.disposition, TransactionDisposition::Accepted);
        assert_eq!(first.receipt.revision, 1);
        assert_eq!(first.receipt.result, b"result");

        let retry = coordinator.execute(request).expect("exact covered retry");
        assert_eq!(retry.disposition, TransactionDisposition::InertRetry);
        assert_eq!(retry.receipt, first.receipt);
        let (store, _) = coordinator.into_parts();
        assert_eq!(store.audit_len(), 1, "retry does not repeat audit");
        assert_eq!(store.outbox.len(), 1, "retry does not repeat outbox");
        assert_eq!(store.quota_used(b"subject", b"objects"), 1);
    }

    #[test]
    fn m8_transaction_collision_changed_intent_and_pending_subject_are_refused() {
        let mut coordinator = coordinator();
        let pending = test_intent("publish", "collision", "subject", 2);
        {
            let (store, _) = coordinator_mut_parts(&mut coordinator);
            store
                .reserve_operation(&pending, &test_commit(0, 0, b"state", b"result"))
                .expect("seed pending reservation");
        }

        let mut changed = test_request("publish", "collision", "subject", 3, 0, 0, b"changed");
        changed.commit.state = b"changed".to_vec();
        assert_eq!(
            coordinator.execute(changed),
            Err(TransactionFailure::Conflict(
                "pending reservation identity changed"
            ))
        );

        let duplicate_subject = test_request("publish", "new-request", "subject", 4, 0, 0, b"new");
        assert_eq!(
            coordinator.execute(duplicate_subject),
            Err(TransactionFailure::Conflict("durable coordinates changed"))
        );

        let exact = test_request("publish", "collision", "subject", 2, 0, 0, b"state");
        let completed = coordinator
            .execute(exact)
            .expect("exact pending intent resumes");
        assert_eq!(completed.disposition, TransactionDisposition::Accepted);
    }

    #[test]
    fn m8_transaction_contention_cas_loser_does_not_overwrite_winner() {
        let mut coordinator = coordinator();
        let establish = test_request("publish", "establish", "subject", 5, 0, 0, b"base");
        let established = coordinator.execute(establish).expect("base commit");
        assert_eq!(established.receipt.revision, 1);

        let base_fence = established.receipt.fence.get();
        let winner_input =
            test_request("publish", "winner", "subject", 6, 1, base_fence, b"winner");
        let loser_input = test_request("publish", "loser", "subject", 7, 1, base_fence, b"loser");
        let winner = coordinator.execute(winner_input).expect("winner commits");
        assert_eq!(winner.receipt.revision, 2);
        assert_eq!(
            coordinator.execute(loser_input),
            Err(TransactionFailure::Conflict("durable coordinates changed"))
        );
        let (store, _) = coordinator.into_parts();
        assert_eq!(store.states[b"subject".as_slice()].2, b"winner".to_vec());
        assert_eq!(store.audit_len(), 2, "losing CAS wrote no audit row");
    }

    #[test]
    fn m8_transaction_stale_delete_cannot_remove_winner_object() {
        let mut coordinator = coordinator();
        let path = object_path("delete-race");
        {
            let (store, _) = coordinator_mut_parts(&mut coordinator);
            let first = store
                .write_no_replace(&path, b"old")
                .expect("initial write");
            store
                .delete_no_replace(&path, first.generation, first.fence)
                .expect("exact delete");
            let winner = store
                .write_no_replace(&path, b"winner")
                .expect("winner write");
            assert_eq!(
                store.delete_no_replace(&path, first.generation, first.fence),
                Err(StorageFailure::FenceMismatch {
                    expected: first.fence.get(),
                    actual: winner.fence.get(),
                })
            );
            assert!(store.objects.contains_key(&path.as_bytes().to_vec()));
        }
    }

    #[test]
    fn m8_transaction_crash_after_commit_is_indeterminate_and_recovers_once() {
        let mut coordinator = coordinator();
        let request = test_request("publish", "crash", "subject", 8, 0, 0, b"crash-state");
        {
            let (store, _) = coordinator_mut_parts(&mut coordinator);
            store.fail_after_commit = true;
        }
        assert_eq!(
            coordinator.execute(request.clone()),
            Err(TransactionFailure::Indeterminate)
        );
        let retry = coordinator.execute(request).expect("covered exact retry");
        assert_eq!(retry.disposition, TransactionDisposition::InertRetry);
        let (store, _) = coordinator.into_parts();
        assert_eq!(
            store.audit_len(),
            1,
            "uncertain response did not duplicate effect"
        );
        assert_eq!(store.outbox.len(), 1);
    }

    #[test]
    fn m8_transaction_missing_coverage_withholds_ack_then_reconciles() {
        let mut coordinator = TransactionCoordinator::new(
            MemoryStore::default(),
            MemoryCoverage {
                cover_all: false,
                covered: BTreeSet::new(),
            },
        );
        let request = test_request("publish", "coverage", "subject", 9, 0, 0, b"covered-state");
        assert_eq!(
            coordinator.execute(request.clone()),
            Err(TransactionFailure::Indeterminate)
        );
        let effect = {
            let (store, _) = coordinator_mut_parts(&mut coordinator);
            store
                .intents
                .values()
                .next()
                .and_then(|row| row.receipt.clone())
                .expect("commit durable before coverage")
                .effect_digest
        };
        {
            let (_, coverage) = coordinator_mut_parts(&mut coordinator);
            coverage.covered.insert(effect);
        }
        let retry = coordinator
            .execute(request)
            .expect("coverage reconciles retry");
        assert_eq!(retry.disposition, TransactionDisposition::InertRetry);
    }

    #[test]
    fn m8_transaction_quota_edge_exact_retry_is_free_and_one_over_rolls_back() {
        let mut coordinator = coordinator();
        let mut first_request = test_request("publish", "quota-first", "subject", 10, 0, 0, b"q1");
        first_request.commit.quota = vec![QuotaCharge {
            resource: b"bytes".to_vec(),
            amount: 7,
            limit: 10,
        }];
        let first = coordinator
            .execute(first_request.clone())
            .expect("first quota commit");
        coordinator
            .execute(first_request)
            .expect("exact retry resolves before quota");
        let first_fence = first.receipt.fence.get();

        let mut over = test_request(
            "publish",
            "quota-over",
            "subject",
            11,
            1,
            first_fence,
            b"over",
        );
        over.commit.quota = vec![QuotaCharge {
            resource: b"bytes".to_vec(),
            amount: 4,
            limit: 10,
        }];
        over.objects.push(ImmutableObject {
            path: object_path("over-limit"),
            bytes: b"must-not-stage".to_vec(),
        });
        assert_eq!(
            coordinator.execute(over),
            Err(TransactionFailure::QuotaExceeded)
        );

        let mut edge = test_request(
            "publish",
            "quota-edge",
            "subject",
            12,
            1,
            first_fence,
            b"edge",
        );
        edge.commit.quota = vec![QuotaCharge {
            resource: b"bytes".to_vec(),
            amount: 3,
            limit: 10,
        }];
        coordinator.execute(edge).expect("exact limit is allowed");
        let (store, _) = coordinator.into_parts();
        assert_eq!(store.quota_used(b"subject", b"bytes"), 10);
        assert_eq!(store.audit_len(), 2, "over-limit operation wrote no audit");
        assert!(!store
            .objects
            .contains_key(&object_path("over-limit").as_bytes()));
        assert_eq!(store.states[b"subject".as_slice()].2, b"edge".to_vec());
    }

    #[test]
    fn m8_transaction_no_replace_collision_compares_exact_bytes() {
        let mut store = MemoryStore::default();
        let path = object_path("bytes");
        let first = store
            .write_no_replace(&path, b"same")
            .expect("first object");
        let exact = store
            .write_no_replace(&path, b"same")
            .expect("exact bytes are an idempotent collision");
        assert!(exact.existed);
        assert_eq!(exact.fence, first.fence);
        assert_eq!(
            store.write_no_replace(&path, b"different"),
            Err(StorageFailure::AlreadyExists)
        );
        assert_eq!(store.objects[&path.as_bytes()].0, b"same".to_vec());
    }

    #[test]
    fn m8_transaction_abort_pending_is_fenced_and_unblocks_subject() {
        let mut coordinator = coordinator();
        let abandoned = test_intent("publish", "abandoned", "subject", 20);
        let reservation_fence = {
            let (store, _) = coordinator_mut_parts(&mut coordinator);
            store
                .reserve_operation(&abandoned, &test_commit(0, 0, b"state", b"result"))
                .expect("seed pending reservation");
            match store
                .resolve_operation(b"publish", b"abandoned")
                .expect("resolve pending")
            {
                FencedResolution::Pending {
                    reservation_fence, ..
                } => reservation_fence,
                other => panic!("expected pending reservation, got {other:?}"),
            }
        };

        let next = test_request("publish", "next-request", "subject", 21, 0, 0, b"next");
        assert_eq!(
            coordinator.execute(next.clone()),
            Err(TransactionFailure::Conflict("durable coordinates changed"))
        );

        coordinator
            .abort_pending_operation(b"publish", b"abandoned", reservation_fence + 99)
            .expect("wrong fence abort is inert");
        assert_eq!(
            coordinator.execute(next.clone()),
            Err(TransactionFailure::Conflict("durable coordinates changed"))
        );

        coordinator
            .abort_pending_operation(b"publish", b"abandoned", reservation_fence)
            .expect("matching fence releases pending reservation");
        let committed = coordinator
            .execute(next.clone())
            .expect("new request on same subject succeeds after abort");
        assert_eq!(committed.disposition, TransactionDisposition::Accepted);
        assert_eq!(committed.receipt.revision, 1);

        coordinator
            .abort_pending_operation(b"publish", b"next-request", committed.receipt.fence.get())
            .expect("abort never deletes committed receipt");
        let retry = coordinator
            .execute(next)
            .expect("committed receipt remains intact");
        assert_eq!(retry.disposition, TransactionDisposition::InertRetry);
    }

    #[test]
    fn m8_transaction_schema_partitions_pending_subject_quota_and_effect_rows() {
        assert!(TRANSACTION_SCHEMA_SQL.contains("tx_intents"));
        assert!(TRANSACTION_SCHEMA_SQL.contains("PRIMARY KEY(scope_key,operation,request_id)"));
        assert!(TRANSACTION_SCHEMA_SQL.contains("WHERE status=0"));
        assert!(TRANSACTION_SCHEMA_SQL.contains("tx_quota"));
        assert!(TRANSACTION_SCHEMA_SQL.contains("effect_digest"));
        assert!(TRANSACTION_SCHEMA_SQL.contains("reservation_fence"));
        assert!(TRANSACTION_SCHEMA_SQL.contains("reserved_at"));
    }

    #[test]
    fn m8_transaction_journal_entry_persists_atomically_and_binds_effect_digest() {
        let mut coordinator = coordinator();
        let mut req_without = test_request("enroll", "req-plain", "subject-a", 1, 0, 0, b"head-1");
        let mut req_with = test_request("enroll", "req-journal", "subject-b", 1, 0, 0, b"head-1");
        req_with.commit.journal_entry = Some(b"event-1".to_vec());

        let plain = coordinator.execute(req_without.clone()).unwrap();
        let journaled = coordinator.execute(req_with.clone()).unwrap();
        assert_eq!(plain.receipt.state_digest, journaled.receipt.state_digest);
        assert_ne!(
            plain.receipt.effect_digest, journaled.receipt.effect_digest,
            "journal_entry must cryptographically bind into effect_digest"
        );

        let (store, _) = coordinator_mut_parts(&mut coordinator);
        assert_eq!(
            store.journal.get(&(b"subject-b".to_vec(), 1)),
            Some(&b"event-1".to_vec())
        );
        assert!(!store.journal.contains_key(&(b"subject-a".to_vec(), 1)));

        // Empty journal entry is rejected before touching the store.
        req_without.intent.request_id = b"req-empty-journal".to_vec();
        req_without.commit.expected_revision = 1;
        req_without.commit.expected_fence = plain.receipt.fence;
        req_without.commit.journal_entry = Some(Vec::new());
        assert_eq!(
            coordinator.execute(req_without),
            Err(TransactionFailure::InvalidInput("journal entry boundary"))
        );

        // Backfill without journal_entry is rejected.
        let mut req_bad_backfill = test_request(
            "enroll",
            "req-bad-backfill",
            "subject-b",
            2,
            1,
            1,
            b"head-2",
        );
        req_bad_backfill.commit.journal_backfill = vec![b"legacy".to_vec()];
        assert_eq!(
            coordinator.execute(req_bad_backfill),
            Err(TransactionFailure::InvalidInput(
                "journal backfill requires journal entry"
            ))
        );
    }

    fn coordinator_mut_parts(
        coordinator: &mut TransactionCoordinator<MemoryStore, MemoryCoverage>,
    ) -> (&mut MemoryStore, &mut MemoryCoverage) {
        // Tests need to seed coverage and crash points without weakening the
        // production API. This helper uses the privacy of the child test module.
        (&mut coordinator.store, &mut coordinator.coverage)
    }
}
