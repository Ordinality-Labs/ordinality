//! PostgreSQL-backed storage adapters for M7 hosted operations.
//!
//! Keys include a digest of the canonical HostedScope encoding. This prevents
//! path and object identity collisions across tenant/repository scopes.
//! Authenticated TLS sessions are reused through a bounded connection pool
//! with short-TTL replication probes, writes run in transactions with
//! synchronous remote apply, and post-commit verifications reread through an
//! independent pooled session.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::time::Duration;
#[cfg(feature = "postgres")]
use std::{fmt, str::FromStr};

#[cfg(feature = "postgres")]
use postgres::{config::SslMode, Config as PgConfig};
use pqvcs_server_error::{BackendError, BackendErrorKind, StorageFailure};
#[cfg(feature = "postgres")]
use pqvcs_server_foundation::storage::{
    FenceToken, PublishMode, PublishReceipt, StorageObjectMetadata, StoragePath,
};
#[cfg(feature = "postgres")]
use pqvcs_wire::hosted_enrollment::HostedScope;
use pqvcs_wire::sha384;

mod audit_replay;
pub use audit_replay::HostedAuditReplay;
#[cfg(feature = "postgres")]
mod batch;
#[cfg(feature = "postgres")]
mod export_batch;
#[cfg(feature = "postgres")]
mod journal;
#[cfg(feature = "postgres")]
mod pool;
#[cfg(feature = "postgres")]
mod purge_batch;
#[cfg(any(feature = "postgres", test))]
mod read_bounded;
#[cfg(feature = "postgres")]
use pool::{ConnectionPool, DurableTx, PgBackend, PoolSettings, PooledClient};
#[cfg(feature = "postgres")]
pub use pool::{
    PoolStats, DEFAULT_POOL_CHECKOUT_TIMEOUT, DEFAULT_POOL_IDLE_TIMEOUT, DEFAULT_POOL_MAX_SIZE,
    DEFAULT_PROBE_CACHE_TTL,
};

/// Independent custody coverage receipts and acknowledgement binding.
pub mod custody;
/// Sealed backup, continuous journal, scoped rotation, and quarantined restore support.
pub mod recovery;
/// Fenced operation transactions, atomic rereads, and acknowledgement coverage.
pub mod transaction;

/// Maximum canonical scope encoding accepted by the adapter.
pub const MAX_SCOPE_BYTES: usize = 16_384;
/// Maximum operation or request identifier size.
pub const MAX_ID_BYTES: usize = 128;
/// Maximum state, audit, outbox or result record size.
pub const MAX_RECORD_BYTES: usize = 16_777_216;
/// Maximum total byte length of a single export blob stored via `HostedArchiveStore`
/// (accommodates `MAX_EXPORT_AGGREGATE_BYTES` = 64 MiB plus package framing overhead).
pub const MAX_EXPORT_BLOB_BYTES: usize = 134_217_728;
/// Maximum outbox items attached to one commit.
pub const MAX_OUTBOX_ITEMS: usize = 256;
/// Default lease duration before an orphaned pending reservation may be reaped.
pub const DEFAULT_PENDING_RESERVATION_TTL: Duration = Duration::from_secs(30);

#[cfg(feature = "postgres")]
pub(crate) const PG_CHUNKED_EXPORT_TAG: &[u8] = b"pqvcs/pg-chunked-export/v1\0";

#[cfg(any(feature = "postgres", test))]
const SCHEMA_SQL: &str = "
CREATE SCHEMA IF NOT EXISTS pqvcs_hosted_store;
CREATE SEQUENCE IF NOT EXISTS pqvcs_hosted_store.fence_seq AS BIGINT NO CYCLE;
CREATE TABLE IF NOT EXISTS pqvcs_hosted_store.chunks (
 scope_key BYTEA NOT NULL CHECK(octet_length(scope_key)=48), digest BYTEA NOT NULL CHECK(octet_length(digest)=48), body BYTEA NOT NULL,
 PRIMARY KEY(scope_key,digest));
CREATE TABLE IF NOT EXISTS pqvcs_hosted_store.objects (
 scope_key BYTEA NOT NULL CHECK(octet_length(scope_key)=48), path BYTEA NOT NULL, digest BYTEA NOT NULL CHECK(octet_length(digest)=48),
 generation BYTEA NOT NULL CHECK(octet_length(generation)=8), fence BYTEA NOT NULL CHECK(octet_length(fence)=8),
 PRIMARY KEY(scope_key,path), FOREIGN KEY(scope_key,digest) REFERENCES pqvcs_hosted_store.chunks(scope_key,digest));
DROP INDEX IF EXISTS pqvcs_hosted_store.objects_scope_path;
CREATE TABLE IF NOT EXISTS pqvcs_hosted_store.barriers (barrier_id BIGSERIAL PRIMARY KEY, scope_key BYTEA NOT NULL CHECK(octet_length(scope_key)=48), prefix BYTEA NOT NULL);
CREATE TABLE IF NOT EXISTS pqvcs_hosted_store.state (
 scope_key BYTEA NOT NULL CHECK(octet_length(scope_key)=48), subject BYTEA NOT NULL, revision BYTEA NOT NULL CHECK(octet_length(revision)=8),
 fence BYTEA NOT NULL CHECK(octet_length(fence)=8), state BYTEA NOT NULL, PRIMARY KEY(scope_key,subject));
CREATE TABLE IF NOT EXISTS pqvcs_hosted_store.journal (
 scope_key BYTEA NOT NULL CHECK(octet_length(scope_key)=48), subject BYTEA NOT NULL, sequence BYTEA NOT NULL CHECK(octet_length(sequence)=8),
 payload BYTEA NOT NULL, PRIMARY KEY(scope_key,subject,sequence));
CREATE TABLE IF NOT EXISTS pqvcs_hosted_store.audit (audit_id BIGSERIAL PRIMARY KEY, scope_key BYTEA NOT NULL CHECK(octet_length(scope_key)=48), subject BYTEA NOT NULL, payload BYTEA NOT NULL);
CREATE INDEX IF NOT EXISTS audit_scope_subject_id ON pqvcs_hosted_store.audit(scope_key,subject,audit_id);
CREATE TABLE IF NOT EXISTS pqvcs_hosted_store.outbox (outbox_id BIGSERIAL PRIMARY KEY, scope_key BYTEA NOT NULL CHECK(octet_length(scope_key)=48), subject BYTEA NOT NULL, payload BYTEA NOT NULL, delivered BOOLEAN NOT NULL DEFAULT FALSE);
CREATE INDEX IF NOT EXISTS outbox_pending ON pqvcs_hosted_store.outbox(scope_key,outbox_id) WHERE delivered=FALSE;
CREATE TABLE IF NOT EXISTS pqvcs_hosted_store.pending (
 scope_key BYTEA NOT NULL CHECK(octet_length(scope_key)=48), operation BYTEA NOT NULL, request_id BYTEA NOT NULL, subject BYTEA NOT NULL,
 request_digest BYTEA NOT NULL CHECK(octet_length(request_digest)=48), status SMALLINT NOT NULL CHECK(status IN (0,1)), result BYTEA,
 PRIMARY KEY(scope_key,operation,request_id), CHECK((status=0 AND result IS NULL) OR (status=1 AND result IS NOT NULL)));
CREATE UNIQUE INDEX IF NOT EXISTS pending_scope_operation_subject
 ON pqvcs_hosted_store.pending(scope_key,operation,subject) WHERE status=0;
";

#[cfg(any(feature = "postgres", test))]
pub(crate) const LIST_PREFIX_NON_EMPTY_SQL: &str = "SELECT path FROM ((SELECT path FROM pqvcs_hosted_store.objects WHERE scope_key=$1 AND path=$2) UNION ALL (SELECT path FROM pqvcs_hosted_store.objects WHERE scope_key=$1 AND path>=$3 AND path<$4 ORDER BY path LIMIT $5)) AS matched ORDER BY path LIMIT $5";
#[cfg(feature = "postgres")]
pub(crate) const VERIFY_CREATED_BATCH_SQL: &str = "SELECT path,generation,fence,digest FROM pqvcs_hosted_store.objects WHERE scope_key=$1 AND path = ANY($2::bytea[])";

pub(crate) const UNAVAILABLE: StorageFailure =
    StorageFailure::Backend(BackendError::new(BackendErrorKind::Unavailable));
#[cfg(any(feature = "postgres", test))]
pub(crate) const CORRUPT: StorageFailure =
    StorageFailure::Backend(BackendError::new(BackendErrorKind::CorruptedState));

#[cfg(feature = "postgres")]
mod config;
#[cfg(any(feature = "postgres", test))]
mod helpers;
mod state_store;
#[cfg(feature = "postgres")]
mod storage_fs;

#[cfg(feature = "postgres")]
pub(crate) use config::probe_leaf_digest_with;
#[cfg(feature = "postgres")]
use config::{build_tls_connector, validate_tls_session, verify_leaf_pin};
#[cfg(feature = "postgres")]
pub use config::{
    PgTlsEndpointObservation, PgTlsSessionObservation, StoreConfig, StoreConfigError,
};
#[cfg(any(feature = "postgres", test))]
use helpers::{check_file, check_id, check_outbox, check_record, decode_u64, prefix_range_bounds};
#[cfg(feature = "postgres")]
use helpers::{
    decode_digest, decode_object_metadata, fresh_fence, map_pg_error,
    verify_created_batch_metadata, ExpectedBatchObject, ObservedBatchRow,
};
pub use state_store::{
    HostedStateStore, JournalEntry, JournalSnapshot, PendingResolution, StateCommit, StateSnapshot,
};

/// PostgreSQL adapter pinned to one validated hosted scope.
#[cfg(feature = "postgres")]
#[derive(Clone)]
pub struct PgHostedStore {
    config: StoreConfig,
    scope: HostedScope,
    scope_key: [u8; 48],
    pool: ConnectionPool,
}

#[cfg(feature = "postgres")]
impl fmt::Debug for PgHostedStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PgHostedStore")
            .field("config", &self.config)
            .field("scope_key", &"<sha384>")
            .finish()
    }
}

#[cfg(feature = "postgres")]
impl PgHostedStore {
    /// Creates a scope-bound adapter. The scope digest is domain-separated and
    /// is included in every data query. PostgreSQL connection parameters and
    /// TLS configuration are parsed and built once during construction.
    pub fn new(config: StoreConfig, scope: HostedScope) -> Result<Self, StorageFailure> {
        let encoded = scope
            .encode_vec()
            .map_err(|_| StorageFailure::InvalidPath)?;
        if encoded.is_empty() || encoded.len() > MAX_SCOPE_BYTES {
            return Err(StorageFailure::BoundsExceeded);
        }
        let mut pg_config = PgConfig::from_str(&config.connection).map_err(|_| UNAVAILABLE)?;
        pg_config
            .ssl_mode(SslMode::Require)
            .connect_timeout(config.connect_timeout)
            .application_name("pqvcs-hosted-store");
        let tls_connector = build_tls_connector(&config)?;
        let pool = ConnectionPool::new(
            PgBackend::new(
                pg_config,
                tls_connector,
                config.leaf_certificate_pin,
                config.connect_timeout,
                config.statement_timeout,
            ),
            PoolSettings {
                max_size: config.pool_max_size,
                checkout_timeout: config.pool_checkout_timeout,
                idle_timeout: config.pool_idle_timeout,
                probe_cache_ttl: config.probe_cache_ttl,
            },
        );
        let mut preimage = b"pqvcs/hosted-store/scope/v1\0".to_vec();
        preimage.extend_from_slice(&encoded);
        Ok(Self {
            config,
            scope,
            scope_key: sha384(&preimage),
            pool,
        })
    }

    /// Returns a read-only snapshot of this store's connection pool counters.
    pub fn pool_stats(&self) -> PoolStats {
        self.pool.stats()
    }

    /// Returns the domain-separated partition key derived from the validated
    /// hosted scope that scopes every durable row owned by this adapter. The
    /// value is not a secret or tenant payload, and is suitable for comparing
    /// scope-bound configuration or binding scoped operations evidence.
    pub const fn scope_key(&self) -> [u8; 48] {
        self.scope_key
    }

    /// Performs the real PostgreSQL SSLRequest upgrade on a fresh TCP
    /// connection and returns the authenticated leaf-certificate digest.
    ///
    /// This probe sends only the protocol's fixed eight-byte SSL negotiation
    /// request. It sends no startup packet, credential, query or application
    /// payload, then closes the upgraded connection after certificate capture.
    pub fn probe_tls_endpoint(&self) -> Result<PgTlsEndpointObservation, StorageFailure> {
        let leaf_digest = probe_leaf_digest_with(
            self.pool.pg_config(),
            self.pool.tls_connector(),
            self.config.connect_timeout,
            self.config.statement_timeout,
            true,
        )?;
        verify_leaf_pin(self.config.leaf_certificate_pin, &leaf_digest)?;
        Ok(PgTlsEndpointObservation { leaf_digest })
    }

    /// Rereads PostgreSQL's own TLS protocol and cipher facts through a fresh
    /// authenticated connection. The result is redacted and contains no
    /// credential, query payload or tenant data.
    pub fn reread_tls_session(&self) -> Result<PgTlsSessionObservation, StorageFailure> {
        let mut client = self.pool.connect_fresh_unpooled()?;
        let row = client
            .query_one(
                "SELECT ssl,version,cipher FROM pg_stat_ssl WHERE pid=pg_backend_pid()",
                &[],
            )
            .map_err(map_pg_error)?;
        let ssl: bool = row.get(0);
        let protocol_version: Option<String> = row.get(1);
        let cipher: Option<String> = row.get(2);
        validate_tls_session(ssl, protocol_version, cipher)
    }

    /// Installs the version-one database schema. Normal construction never
    /// mutates the database or runs migrations.
    ///
    /// Because `install_schema` executes `SCHEMA_SQL` inside a single
    /// transaction block, operators upgrading existing databases with large
    /// `pqvcs_hosted_store.audit` tables should pre-create the composite index
    /// online outside a transaction before running `install_schema`:
    /// `CREATE INDEX CONCURRENTLY IF NOT EXISTS audit_scope_subject_id ON pqvcs_hosted_store.audit(scope_key,subject,audit_id);`.
    pub fn install_schema(&self) -> Result<(), StorageFailure> {
        let mut client = self.checkout()?;
        let mut tx = client.begin()?;
        tx.batch_execute(SCHEMA_SQL)?;
        tx.batch_execute(recovery::RECOVERY_SCHEMA_SQL)?;
        tx.batch_execute(transaction::TRANSACTION_SCHEMA_SQL)?;
        tx.commit()
    }

    /// Returns this adapter's immutable scope.
    pub fn scope(&self) -> &HostedScope {
        &self.scope
    }

    pub(crate) fn checkout(&self) -> Result<PooledClient, StorageFailure> {
        self.pool.checkout()
    }

    pub(crate) fn hold_for_independent_verification(
        &self,
        writer: PooledClient,
    ) -> Option<PooledClient> {
        if self.pool.max_size() >= 2 {
            Some(writer)
        } else {
            drop(writer);
            None
        }
    }

    pub(crate) fn checkout_verification(
        &self,
        writer: PooledClient,
    ) -> Result<(Option<PooledClient>, PooledClient), StorageFailure> {
        let held = self.hold_for_independent_verification(writer);
        let verifier = self.checkout()?;
        Ok((held, verifier))
    }

    pub(crate) fn read_object(
        &self,
        client: &mut PooledClient,
        path: &StoragePath,
    ) -> Result<(Vec<u8>, StorageObjectMetadata), StorageFailure> {
        check_file(path)?;
        let path_bytes = path.as_bytes();
        let row = client.query_opt("SELECT c.body,o.generation,o.fence,o.digest FROM pqvcs_hosted_store.objects o JOIN pqvcs_hosted_store.chunks c ON c.scope_key=o.scope_key AND c.digest=o.digest WHERE o.scope_key=$1 AND o.path=$2", &[&&self.scope_key[..], &path_bytes])?.ok_or(StorageFailure::NotFound)?;
        let bytes: Vec<u8> = row.get(0);
        let generation: Vec<u8> = row.get(1);
        let fence: Vec<u8> = row.get(2);
        let stored_digest: Vec<u8> = row.get(3);
        if stored_digest.as_slice() != sha384(&bytes) {
            return Err(CORRUPT);
        }
        Ok((
            bytes,
            StorageObjectMetadata {
                generation: decode_u64(&generation)?,
                fence: FenceToken::new(decode_u64(&fence)?),
            },
        ))
    }

    fn read_object_metadata(
        &self,
        client: &mut PooledClient,
        path: &StoragePath,
    ) -> Result<(StorageObjectMetadata, [u8; 48]), StorageFailure> {
        check_file(path)?;
        let path_bytes = path.as_bytes();
        let row = client
            .query_opt(
                "SELECT generation,fence,digest FROM pqvcs_hosted_store.objects WHERE scope_key=$1 AND path=$2",
                &[&&self.scope_key[..], &path_bytes],
            )?
            .ok_or(StorageFailure::NotFound)?;
        let generation: Vec<u8> = row.get(0);
        let fence: Vec<u8> = row.get(1);
        let stored_digest: Vec<u8> = row.get(2);
        decode_object_metadata(&generation, &fence, &stored_digest)
    }

    fn insert_chunk_with_digest(
        tx: &mut DurableTx<'_>,
        scope: &[u8; 48],
        digest: [u8; 48],
        bytes: &[u8],
    ) -> Result<[u8; 48], StorageFailure> {
        let inserted = tx.execute(
            "INSERT INTO pqvcs_hosted_store.chunks(scope_key,digest,body) VALUES($1,$2,$3) ON CONFLICT(scope_key,digest) DO NOTHING",
            &[&&scope[..], &&digest[..], &bytes],
        )?;
        if inserted == 0 {
            let existing_len: i32 = tx
                .query_one(
                    "SELECT octet_length(body) FROM pqvcs_hosted_store.chunks WHERE scope_key=$1 AND digest=$2",
                    &[&&scope[..], &&digest[..]],
                )?
                .get(0);
            if usize::try_from(existing_len).ok() != Some(bytes.len()) {
                return Err(CORRUPT);
            }
        } else if inserted != 1 {
            return Err(CORRUPT);
        }
        Ok(digest)
    }

    fn insert_chunk(
        tx: &mut DurableTx<'_>,
        scope: &[u8; 48],
        bytes: &[u8],
    ) -> Result<[u8; 48], StorageFailure> {
        Self::insert_chunk_with_digest(tx, scope, sha384(bytes), bytes)
    }

    fn publish_bytes(
        &self,
        path: &StoragePath,
        bytes: &[u8],
        mode: PublishMode,
    ) -> Result<PublishReceipt, StorageFailure> {
        check_file(path)?;
        if bytes.len() > self.config.max_object_bytes {
            return Err(StorageFailure::BoundsExceeded);
        }
        let path_bytes = path.as_bytes();
        let mut client = self.checkout()?;
        let mut tx = client.begin_durable(self.config.statement_timeout)?;
        let digest = Self::insert_chunk(&mut tx, &self.scope_key, bytes)?;
        let receipt = match mode {
            PublishMode::NoReplace => {
                let fence = fresh_fence(&mut tx)?;
                let inserted = tx.execute("INSERT INTO pqvcs_hosted_store.objects(scope_key,path,digest,generation,fence) VALUES($1,$2,$3,$4,$5) ON CONFLICT(scope_key,path) DO NOTHING", &[&&self.scope_key[..], &path_bytes, &&digest[..], &&0u64.to_be_bytes()[..], &&fence.to_be_bytes()[..]])?;
                if inserted != 1 {
                    return Err(StorageFailure::AlreadyExists);
                }
                PublishReceipt {
                    generation: 0,
                    fence: FenceToken::new(fence),
                }
            }
            PublishMode::ReplaceExpected { generation, fence } => {
                let row = tx.query_opt("SELECT generation,fence FROM pqvcs_hosted_store.objects WHERE scope_key=$1 AND path=$2 FOR UPDATE", &[&&self.scope_key[..], &path_bytes])?.ok_or(StorageFailure::NotFound)?;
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
                let next_generation = generation
                    .checked_add(1)
                    .ok_or(StorageFailure::BoundsExceeded)?;
                let next_fence = fresh_fence(&mut tx)?;
                let updated = tx.execute("UPDATE pqvcs_hosted_store.objects SET digest=$3,generation=$4,fence=$5 WHERE scope_key=$1 AND path=$2 AND generation=$6 AND fence=$7", &[&&self.scope_key[..], &path_bytes, &&digest[..], &&next_generation.to_be_bytes()[..], &&next_fence.to_be_bytes()[..], &&generation.to_be_bytes()[..], &&fence.get().to_be_bytes()[..]])?;
                if updated != 1 {
                    return Err(CORRUPT);
                }
                PublishReceipt {
                    generation: next_generation,
                    fence: FenceToken::new(next_fence),
                }
            }
        };
        tx.commit()?;
        let (_held, mut fresh) = self.checkout_verification(client)?;
        let (metadata, stored_digest) = self.read_object_metadata(&mut fresh, path)?;
        if stored_digest != digest
            || metadata.generation != receipt.generation
            || metadata.fence != receipt.fence
        {
            return Err(StorageFailure::Corrupted);
        }
        Ok(receipt)
    }

    fn barrier(&self, directory: &StoragePath) -> Result<(), StorageFailure> {
        let prefix = directory.as_bytes();
        let mut client = self.checkout()?;
        let mut tx = client.begin_durable(self.config.statement_timeout)?;
        let id: i64 = tx.query_one("INSERT INTO pqvcs_hosted_store.barriers(scope_key,prefix) VALUES($1,$2) RETURNING barrier_id", &[&&self.scope_key[..], &prefix])?.get(0);
        tx.commit()?;
        let (_held, mut fresh) = self.checkout_verification(client)?;
        let found: bool = fresh.query_one("SELECT EXISTS(SELECT 1 FROM pqvcs_hosted_store.barriers WHERE scope_key=$1 AND barrier_id=$2)", &[&&self.scope_key[..], &id])?.get(0);
        if found {
            Ok(())
        } else {
            Err(UNAVAILABLE)
        }
    }

    fn package_path(&self, phase: &str, id: &[u8; 48]) -> Result<StoragePath, StorageFailure> {
        purge_batch::archive_package_path(phase, id)
    }

    fn ensure_scope(&self, scope: &HostedScope) -> Result<(), StorageFailure> {
        if scope == &self.scope {
            Ok(())
        } else {
            Err(StorageFailure::PermissionDenied)
        }
    }

    fn read_package(&mut self, phase: &str, id: &[u8; 48]) -> Result<Vec<u8>, StorageFailure> {
        let mut fresh = self.checkout()?;
        self.read_object(&mut fresh, &self.package_path(phase, id)?)
            .map(|(bytes, _)| bytes)
    }
}

#[cfg(all(feature = "postgres", test))]
use export_batch::{decode_chunked_export_manifest, encode_chunked_export_manifest};
#[cfg(all(feature = "postgres", test))]
use pqvcs_server_foundation::storage::{CreateExclusiveOutcome, FloorStorageFs, StorageFs};
#[cfg(test)]
use read_bounded::{finalize_read_at_slice, pg_read_at_slice_bounds};
#[cfg(test)]
mod tests;

#[cfg(test)]
mod journal_tests;

#[cfg(test)]
mod read_bounded_tests;
