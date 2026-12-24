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

use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::net::{TcpStream, ToSocketAddrs};
use std::{fmt, str::FromStr, time::Duration};

use aws_lc_rs::digest;
use native_tls::{Certificate, Protocol, TlsConnector};
use postgres::{config::SslMode, Config as PgConfig};
use pqvcs_server_error::{BackendError, BackendErrorKind, StorageFailure};
use pqvcs_server_foundation::{
    seams::{AdapterKind, SeamAdapter},
    storage::{
        CreateExclusiveOutcome, FenceToken, FloorStorageFs, HostedArchiveStore, PublishMode,
        PublishReceipt, StorageFs, StorageObjectMetadata, StoragePath, DEFAULT_MAX_OBJECT_BYTES,
    },
};
use pqvcs_wire::hosted_enrollment::HostedScope;

mod pool;
use pool::{ConnectionPool, DurableTx, PgBackend, PoolSettings, PooledClient};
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

const PG_CHUNKED_EXPORT_TAG: &[u8] = b"pqvcs/pg-chunked-export/v1\0";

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
CREATE TABLE IF NOT EXISTS pqvcs_hosted_store.outbox (outbox_id BIGSERIAL PRIMARY KEY, scope_key BYTEA NOT NULL CHECK(octet_length(scope_key)=48), subject BYTEA NOT NULL, payload BYTEA NOT NULL, delivered BOOLEAN NOT NULL DEFAULT FALSE);
CREATE INDEX IF NOT EXISTS outbox_pending ON pqvcs_hosted_store.outbox(scope_key,outbox_id) WHERE delivered=FALSE;
CREATE TABLE IF NOT EXISTS pqvcs_hosted_store.pending (
 scope_key BYTEA NOT NULL CHECK(octet_length(scope_key)=48), operation BYTEA NOT NULL, request_id BYTEA NOT NULL, subject BYTEA NOT NULL,
 request_digest BYTEA NOT NULL CHECK(octet_length(request_digest)=48), status SMALLINT NOT NULL CHECK(status IN (0,1)), result BYTEA,
 PRIMARY KEY(scope_key,operation,request_id), CHECK((status=0 AND result IS NULL) OR (status=1 AND result IS NOT NULL)));
CREATE UNIQUE INDEX IF NOT EXISTS pending_scope_operation_subject
 ON pqvcs_hosted_store.pending(scope_key,operation,subject) WHERE status=0;
";

const LIST_PREFIX_NON_EMPTY_SQL: &str = "SELECT path FROM ((SELECT path FROM pqvcs_hosted_store.objects WHERE scope_key=$1 AND path=$2) UNION ALL (SELECT path FROM pqvcs_hosted_store.objects WHERE scope_key=$1 AND path>=$3 AND path<$4 ORDER BY path LIMIT $5)) AS matched ORDER BY path LIMIT $5";
const VERIFY_CREATED_BATCH_SQL: &str = "SELECT path,generation,fence,digest FROM pqvcs_hosted_store.objects WHERE scope_key=$1 AND path = ANY($2::bytea[])";

const UNAVAILABLE: StorageFailure =
    StorageFailure::Backend(BackendError::new(BackendErrorKind::Unavailable));
const CORRUPT: StorageFailure =
    StorageFailure::Backend(BackendError::new(BackendErrorKind::CorruptedState));
const REQUIRED_TLS_VERSION: &str = "TLSv1.3";

/// PostgreSQL connection and resource limits. The connection field is redacted
/// from Debug output because it may contain credentials.
#[derive(Clone)]
pub struct StoreConfig {
    connection: String,
    root_certificate_pem: Option<Vec<u8>>,
    leaf_certificate_pin: Option<[u8; 48]>,
    connect_timeout: Duration,
    statement_timeout: Duration,
    pending_reservation_ttl: Duration,
    max_object_bytes: usize,
    max_read_bytes: usize,
    pool_max_size: usize,
    pool_checkout_timeout: Duration,
    pool_idle_timeout: Duration,
    probe_cache_ttl: Duration,
}

impl fmt::Debug for StoreConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoreConfig")
            .field("connection", &"<redacted>")
            .field(
                "root_certificate_pem",
                &self.root_certificate_pem.as_ref().map(|_| "<configured>"),
            )
            .field(
                "leaf_certificate_pin",
                &self.leaf_certificate_pin.as_ref().map(|_| "<configured>"),
            )
            .field("connect_timeout", &self.connect_timeout)
            .field("statement_timeout", &self.statement_timeout)
            .field("pending_reservation_ttl", &self.pending_reservation_ttl)
            .field("max_object_bytes", &self.max_object_bytes)
            .field("max_read_bytes", &self.max_read_bytes)
            .field("pool_max_size", &self.pool_max_size)
            .field("pool_checkout_timeout", &self.pool_checkout_timeout)
            .field("pool_idle_timeout", &self.pool_idle_timeout)
            .field("probe_cache_ttl", &self.probe_cache_ttl)
            .finish()
    }
}

impl StoreConfig {
    /// Creates a TLS-verified configuration with finite default budgets.
    pub fn new(connection: impl Into<String>) -> Result<Self, StoreConfigError> {
        Self::with_limits(
            connection,
            Duration::from_secs(5),
            Duration::from_secs(15),
            DEFAULT_MAX_OBJECT_BYTES,
            DEFAULT_MAX_OBJECT_BYTES,
        )
    }

    /// Creates a configuration with explicit finite limits and timeouts.
    pub fn with_limits(
        connection: impl Into<String>,
        connect_timeout: Duration,
        statement_timeout: Duration,
        max_object_bytes: usize,
        max_read_bytes: usize,
    ) -> Result<Self, StoreConfigError> {
        let connection = connection.into();
        if connection.is_empty()
            || connect_timeout.is_zero()
            || statement_timeout.is_zero()
            || max_object_bytes == 0
            || max_read_bytes == 0
        {
            return Err(StoreConfigError::Invalid);
        }
        Ok(Self {
            connection,
            root_certificate_pem: None,
            leaf_certificate_pin: None,
            connect_timeout,
            statement_timeout,
            pending_reservation_ttl: DEFAULT_PENDING_RESERVATION_TTL,
            max_object_bytes,
            max_read_bytes,
            pool_max_size: DEFAULT_POOL_MAX_SIZE,
            pool_checkout_timeout: DEFAULT_POOL_CHECKOUT_TIMEOUT,
            pool_idle_timeout: DEFAULT_POOL_IDLE_TIMEOUT,
            probe_cache_ttl: DEFAULT_PROBE_CACHE_TTL,
        })
    }

    /// Sets the lease duration after which an orphaned pending reservation may
    /// be reaped by a subsequent reservation on the same `(operation, subject)`.
    pub fn with_pending_reservation_ttl(mut self, ttl: Duration) -> Result<Self, StoreConfigError> {
        if ttl.is_zero() {
            return Err(StoreConfigError::Invalid);
        }
        self.pending_reservation_ttl = ttl;
        Ok(self)
    }

    /// Adds a PEM root certificate while retaining platform trust roots.
    pub fn with_root_certificate_pem(mut self, pem: Vec<u8>) -> Self {
        self.root_certificate_pem = Some(pem);
        self
    }

    /// Pins the expected SHA-384 digest of the server's leaf certificate.
    pub fn with_leaf_certificate_pin(mut self, sha384_digest: [u8; 48]) -> Self {
        self.leaf_certificate_pin = Some(sha384_digest);
        self
    }

    /// Configures the strict upper bound on pooled PostgreSQL connections.
    pub fn with_pool_max_size(mut self, max_size: usize) -> Result<Self, StoreConfigError> {
        if max_size == 0 {
            return Err(StoreConfigError::Invalid);
        }
        self.pool_max_size = max_size;
        Ok(self)
    }

    /// Configures the maximum wait time when checking out a pooled connection.
    pub fn with_pool_checkout_timeout(
        mut self,
        timeout: Duration,
    ) -> Result<Self, StoreConfigError> {
        if timeout.is_zero() {
            return Err(StoreConfigError::Invalid);
        }
        self.pool_checkout_timeout = timeout;
        Ok(self)
    }

    /// Configures the idle duration after which unused pooled connections are evicted.
    pub fn with_pool_idle_timeout(mut self, timeout: Duration) -> Result<Self, StoreConfigError> {
        if timeout.is_zero() {
            return Err(StoreConfigError::Invalid);
        }
        self.pool_idle_timeout = timeout;
        Ok(self)
    }

    /// Configures the TTL for caching a healthy primary and synchronous-standby probe.
    ///
    /// A zero duration disables probe caching so every checkout runs the combined probe.
    pub fn with_probe_cache_ttl(mut self, ttl: Duration) -> Self {
        self.probe_cache_ttl = ttl;
        self
    }
}

/// Invalid store configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreConfigError {
    /// A connection string, timeout or bound is invalid.
    Invalid,
}

impl fmt::Display for StoreConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid hosted-store configuration")
    }
}
impl std::error::Error for StoreConfigError {}

/// Redacted PostgreSQL TLS endpoint facts observed before authentication.
///
/// The digest is SHA-384 of the exact leaf certificate presented after the
/// PostgreSQL SSLRequest upgrade. No credential, query or payload bytes are
/// carried in this observation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgTlsEndpointObservation {
    /// SHA-384 of the authenticated leaf certificate.
    pub leaf_digest: [u8; 48],
}

/// Redacted PostgreSQL TLS session facts reread from the live backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgTlsSessionObservation {
    /// Whether PostgreSQL reports SSL/TLS active for the backend.
    pub ssl: bool,
    /// PostgreSQL-reported TLS protocol version label.
    pub protocol_version: String,
    /// PostgreSQL-reported cipher name, without key material or payload data.
    pub cipher: String,
}

/// PostgreSQL adapter pinned to one validated hosted scope.
pub struct PgHostedStore {
    config: StoreConfig,
    scope: HostedScope,
    scope_key: [u8; 48],
    pool: ConnectionPool,
}

impl fmt::Debug for PgHostedStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PgHostedStore")
            .field("config", &self.config)
            .field("scope_key", &"<sha384>")
            .finish()
    }
}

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
        let mut p = format!("archive/{phase}/").into_bytes();
        for byte in id {
            p.extend_from_slice(format!("{byte:02x}").as_bytes());
        }
        StoragePath::parse(&p).map_err(|_| StorageFailure::InvalidPath)
    }

    fn export_part_path(
        &self,
        export_digest: &[u8; 48],
        part_index: u32,
    ) -> Result<StoragePath, StorageFailure> {
        let mut p = b"archive/export/".to_vec();
        for byte in export_digest {
            p.extend_from_slice(format!("{byte:02x}").as_bytes());
        }
        p.extend_from_slice(format!("/part/{part_index:08}").as_bytes());
        StoragePath::parse(&p).map_err(|_| StorageFailure::InvalidPath)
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

impl SeamAdapter for PgHostedStore {
    const ADAPTER_KIND: AdapterKind = AdapterKind::Production;
}

impl StorageFs for PgHostedStore {
    fn max_read_bytes(&self) -> usize {
        self.config.max_read_bytes
    }
    fn max_object_bytes(&self) -> usize {
        self.config.max_object_bytes
    }
    fn read_at(
        &mut self,
        path: &StoragePath,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, StorageFailure> {
        if buf.len() > self.config.max_read_bytes {
            return Err(StorageFailure::BoundsExceeded);
        }
        check_file(path)?;
        let path_bytes = path.as_bytes();
        let (start, len) = pg_read_at_slice_bounds(offset, buf.len());
        let mut fresh = self.checkout()?;
        let row = fresh
            .query_opt(
                "SELECT octet_length(c.body),substring(c.body from $3 for $4) FROM pqvcs_hosted_store.objects o JOIN pqvcs_hosted_store.chunks c ON c.scope_key=o.scope_key AND c.digest=o.digest WHERE o.scope_key=$1 AND o.path=$2",
                &[&&self.scope_key[..], &path_bytes, &start, &len],
            )?
            .ok_or(StorageFailure::NotFound)?;
        let total_len: i32 = row.get(0);
        let slice: Vec<u8> = row.get(1);
        finalize_read_at_slice(offset, total_len, &slice, buf)
    }
    fn stat(&mut self, path: &StoragePath) -> Result<StorageObjectMetadata, StorageFailure> {
        check_file(path)?;
        let mut fresh = self.checkout()?;
        self.read_object_metadata(&mut fresh, path)
            .map(|(metadata, _)| metadata)
    }
    fn create_exclusive(&mut self, path: &StoragePath, bytes: &[u8]) -> Result<(), StorageFailure> {
        self.publish_bytes(path, bytes, PublishMode::NoReplace)
            .map(|_| ())
    }
    fn create_exclusive_batch(
        &mut self,
        items: &[(&StoragePath, &[u8])],
    ) -> Result<Vec<CreateExclusiveOutcome>, StorageFailure> {
        if items.is_empty() {
            return Ok(Vec::new());
        }
        let mut prepared = Vec::with_capacity(items.len());
        for (path, bytes) in items {
            check_file(path)?;
            if bytes.len() > self.config.max_object_bytes {
                return Err(StorageFailure::BoundsExceeded);
            }
            prepared.push((path.as_bytes(), sha384(bytes), *bytes));
        }

        let mut client = self.checkout()?;
        let mut tx = client.begin_durable(self.config.statement_timeout)?;
        let mut outcomes = Vec::with_capacity(prepared.len());
        let mut created = Vec::new();
        for (path_bytes, digest, bytes) in prepared {
            Self::insert_chunk_with_digest(&mut tx, &self.scope_key, digest, bytes)?;
            let fence = fresh_fence(&mut tx)?;
            let inserted = tx.execute(
                "INSERT INTO pqvcs_hosted_store.objects(scope_key,path,digest,generation,fence) VALUES($1,$2,$3,$4,$5) ON CONFLICT(scope_key,path) DO NOTHING",
                &[
                    &&self.scope_key[..],
                    &path_bytes,
                    &&digest[..],
                    &&0u64.to_be_bytes()[..],
                    &&fence.to_be_bytes()[..],
                ],
            )?;
            if inserted == 1 {
                outcomes.push(CreateExclusiveOutcome::Created);
                created.push(ExpectedBatchObject {
                    path_bytes,
                    digest,
                    fence: FenceToken::new(fence),
                });
            } else if inserted == 0 {
                outcomes.push(CreateExclusiveOutcome::AlreadyExists);
            } else {
                return Err(CORRUPT);
            }
        }

        if created.is_empty() {
            return Ok(outcomes);
        }

        tx.commit()?;
        let (_held, mut fresh) = self.checkout_verification(client)?;
        let created_paths: Vec<Vec<u8>> = created
            .iter()
            .map(|entry| entry.path_bytes.clone())
            .collect();
        let rows = fresh.query(
            VERIFY_CREATED_BATCH_SQL,
            &[&&self.scope_key[..], &created_paths],
        )?;
        let observed: Vec<ObservedBatchRow> = rows
            .into_iter()
            .map(|row| ObservedBatchRow {
                path_bytes: row.get(0),
                generation: row.get(1),
                fence: row.get(2),
                digest: row.get(3),
            })
            .collect();
        verify_created_batch_metadata(&created, &observed)?;
        Ok(outcomes)
    }
    fn publish(
        &mut self,
        path: &StoragePath,
        bytes: &[u8],
        mode: PublishMode,
    ) -> Result<PublishReceipt, StorageFailure> {
        self.publish_bytes(path, bytes, mode)
    }
    fn sync_dir(&mut self, path: &StoragePath) -> Result<(), StorageFailure> {
        self.barrier(path)
    }
    fn list_prefix(
        &mut self,
        prefix: &StoragePath,
        max_entries: usize,
    ) -> Result<Option<Vec<StoragePath>>, StorageFailure> {
        if max_entries == 0 {
            return Ok(Some(Vec::new()));
        }
        let prefix = prefix.as_bytes();
        let limit = i64::try_from(max_entries.saturating_add(1)).unwrap_or(i64::MAX);
        let mut fresh = self.checkout()?;
        let rows = if prefix.is_empty() {
            fresh.query("SELECT path FROM pqvcs_hosted_store.objects WHERE scope_key=$1 ORDER BY path LIMIT $2", &[&&self.scope_key[..], &limit])?
        } else {
            let (lower, upper) = prefix_range_bounds(&prefix);
            fresh.query(
                LIST_PREFIX_NON_EMPTY_SQL,
                &[&&self.scope_key[..], &prefix, &lower, &upper, &limit],
            )?
        };
        if rows.len() > max_entries {
            return Err(StorageFailure::BoundsExceeded);
        }
        let mut paths = Vec::with_capacity(rows.len());
        for row in rows {
            paths.push(StoragePath::parse(&row.get::<_, Vec<u8>>(0)).map_err(|_| CORRUPT)?);
        }
        Ok(Some(paths))
    }
}

impl FloorStorageFs for PgHostedStore {
    fn object_metadata(&self, path: &StoragePath) -> Result<(u64, FenceToken), StorageFailure> {
        check_file(path)?;
        let mut fresh = self.checkout()?;
        self.read_object_metadata(&mut fresh, path)
            .map(|(m, _)| (m.generation, m.fence))
    }
}

impl HostedArchiveStore for PgHostedStore {
    fn stage_package(
        &mut self,
        scope: &HostedScope,
        id: &[u8; 48],
        bytes: &[u8],
    ) -> Result<(), StorageFailure> {
        self.ensure_scope(scope)?;
        let path = self.package_path("staged", id)?;
        match self.create_exclusive(&path, bytes) {
            Ok(()) => Ok(()),
            Err(StorageFailure::AlreadyExists) => {
                let mut fresh = self.checkout()?;
                let (_, stored_digest) = self.read_object_metadata(&mut fresh, &path)?;
                if stored_digest == sha384(bytes) {
                    Ok(())
                } else {
                    Err(StorageFailure::AlreadyExists)
                }
            }
            Err(error) => Err(error),
        }
    }
    fn sync_staged_package(
        &mut self,
        scope: &HostedScope,
        id: &[u8; 48],
    ) -> Result<(), StorageFailure> {
        self.ensure_scope(scope)?;
        self.barrier(&self.package_path("staged", id)?.parent())
    }
    fn read_staged_package(
        &mut self,
        scope: &HostedScope,
        id: &[u8; 48],
    ) -> Result<Vec<u8>, StorageFailure> {
        self.ensure_scope(scope)?;
        self.read_package("staged", id)
    }
    fn publish_package_no_replace(
        &mut self,
        scope: &HostedScope,
        id: &[u8; 48],
        bytes: &[u8],
    ) -> Result<bool, StorageFailure> {
        self.ensure_scope(scope)?;
        let path = self.package_path("published", id)?;
        match self.create_exclusive(&path, bytes) {
            Ok(()) => Ok(true),
            Err(StorageFailure::AlreadyExists) => {
                let mut fresh = self.checkout()?;
                let (_, stored_digest) = self.read_object_metadata(&mut fresh, &path)?;
                if stored_digest != sha384(bytes) {
                    return Err(StorageFailure::AlreadyExists);
                }
                Ok(true)
            }
            Err(e) => Err(e),
        }
    }
    fn sync_package_parent(
        &mut self,
        scope: &HostedScope,
        id: &[u8; 48],
    ) -> Result<(), StorageFailure> {
        self.ensure_scope(scope)?;
        self.barrier(&self.package_path("published", id)?.parent())
    }
    fn read_published_package(
        &mut self,
        scope: &HostedScope,
        id: &[u8; 48],
    ) -> Result<Vec<u8>, StorageFailure> {
        self.ensure_scope(scope)?;
        self.read_package("published", id)
    }
    fn delete_package(&mut self, scope: &HostedScope, id: &[u8; 48]) -> Result<(), StorageFailure> {
        self.ensure_scope(scope)?;
        let staged = self.package_path("staged", id)?.as_bytes();
        let published = self.package_path("published", id)?.as_bytes();
        let mut client = self.checkout()?;
        let mut tx = client.begin_durable(self.config.statement_timeout)?;
        tx.execute(
            "DELETE FROM pqvcs_hosted_store.objects WHERE scope_key=$1 AND path IN ($2,$3)",
            &[&&self.scope_key[..], &staged, &published],
        )?;
        tx.commit()
    }
    fn publish_export_no_replace(
        &mut self,
        scope: &HostedScope,
        export_digest: &[u8; 48],
        bytes: &[u8],
    ) -> Result<bool, StorageFailure> {
        self.ensure_scope(scope)?;
        if bytes.len() > MAX_EXPORT_BLOB_BYTES {
            return Err(StorageFailure::BoundsExceeded);
        }
        let path = self.package_path("export", export_digest)?;
        if bytes.len() <= self.config.max_object_bytes {
            return match self.create_exclusive(&path, bytes) {
                Ok(()) => Ok(true),
                Err(StorageFailure::AlreadyExists) => {
                    let mut fresh = self.checkout()?;
                    let (_, stored_digest) = self.read_object_metadata(&mut fresh, &path)?;
                    if stored_digest != sha384(bytes) {
                        return Err(StorageFailure::AlreadyExists);
                    }
                    Ok(true)
                }
                Err(e) => Err(e),
            };
        }
        let whole_digest = sha384(bytes);
        if whole_digest != *export_digest {
            return Err(StorageFailure::Corrupted);
        }
        let chunk_size = self.config.max_object_bytes;
        let chunks: Vec<&[u8]> = bytes.chunks(chunk_size).collect();
        let chunk_digests: Vec<[u8; 48]> = chunks.iter().map(|chunk| sha384(chunk)).collect();
        let manifest =
            encode_chunked_export_manifest(bytes.len() as u64, whole_digest, &chunk_digests)?;
        if manifest.len() > self.config.max_object_bytes {
            return Err(StorageFailure::BoundsExceeded);
        }
        let manifest_digest = sha384(&manifest);
        let manifest_path_bytes = path.as_bytes();
        let mut client = self.checkout()?;
        let mut tx = client.begin_durable(self.config.statement_timeout)?;
        for (idx, chunk) in chunks.iter().enumerate() {
            let part_index = u32::try_from(idx).map_err(|_| StorageFailure::BoundsExceeded)?;
            let part_path = self.export_part_path(export_digest, part_index)?;
            let part_path_bytes = part_path.as_bytes();
            let part_digest = Self::insert_chunk(&mut tx, &self.scope_key, chunk)?;
            let fence = fresh_fence(&mut tx)?;
            tx.execute(
                "INSERT INTO pqvcs_hosted_store.objects(scope_key,path,digest,generation,fence) VALUES($1,$2,$3,$4,$5) ON CONFLICT(scope_key,path) DO NOTHING",
                &[
                    &&self.scope_key[..],
                    &part_path_bytes,
                    &&part_digest[..],
                    &&0u64.to_be_bytes()[..],
                    &&fence.to_be_bytes()[..],
                ],
            )?;
        }
        let stored_manifest_digest = Self::insert_chunk(&mut tx, &self.scope_key, &manifest)?;
        let fence = fresh_fence(&mut tx)?;
        let inserted = tx.execute(
            "INSERT INTO pqvcs_hosted_store.objects(scope_key,path,digest,generation,fence) VALUES($1,$2,$3,$4,$5) ON CONFLICT(scope_key,path) DO NOTHING",
            &[
                &&self.scope_key[..],
                &manifest_path_bytes,
                &&stored_manifest_digest[..],
                &&0u64.to_be_bytes()[..],
                &&fence.to_be_bytes()[..],
            ],
        )?;
        tx.commit()?;
        let (_held, mut fresh) = self.checkout_verification(client)?;
        let (_, observed_digest) = self.read_object_metadata(&mut fresh, &path)?;
        if inserted == 0 {
            if observed_digest != manifest_digest {
                return Err(StorageFailure::AlreadyExists);
            }
            return Ok(true);
        }
        if observed_digest != manifest_digest {
            return Err(StorageFailure::Corrupted);
        }
        Ok(true)
    }
    fn read_export_package(
        &mut self,
        scope: &HostedScope,
        export_digest: &[u8; 48],
    ) -> Result<Vec<u8>, StorageFailure> {
        self.ensure_scope(scope)?;
        let mut fresh = self.checkout()?;
        let (bytes, _) =
            self.read_object(&mut fresh, &self.package_path("export", export_digest)?)?;
        if !bytes.starts_with(PG_CHUNKED_EXPORT_TAG) {
            return Ok(bytes);
        }
        let manifest = decode_chunked_export_manifest(&bytes)?;
        if manifest.whole_digest != *export_digest {
            return Err(CORRUPT);
        }
        let total_usize = usize::try_from(manifest.total_len).map_err(|_| CORRUPT)?;
        if total_usize > MAX_EXPORT_BLOB_BYTES {
            return Err(CORRUPT);
        }
        let mut out = Vec::with_capacity(total_usize);
        for (idx, expected_digest) in manifest.chunk_digests.iter().enumerate() {
            let part_index = u32::try_from(idx).map_err(|_| CORRUPT)?;
            let part_path = self.export_part_path(export_digest, part_index)?;
            let (part_bytes, _) = self.read_object(&mut fresh, &part_path)?;
            if sha384(&part_bytes) != *expected_digest {
                return Err(CORRUPT);
            }
            if out.len().saturating_add(part_bytes.len()) > total_usize {
                return Err(CORRUPT);
            }
            out.extend_from_slice(&part_bytes);
        }
        if out.len() != total_usize || sha384(&out) != manifest.whole_digest {
            return Err(CORRUPT);
        }
        Ok(out)
    }
    fn delete_export_package(
        &mut self,
        scope: &HostedScope,
        export_digest: &[u8; 48],
    ) -> Result<(), StorageFailure> {
        self.ensure_scope(scope)?;
        let base = self.package_path("export", export_digest)?.as_bytes();
        let (lower, upper) = prefix_range_bounds(&base);
        let mut client = self.checkout()?;
        let mut tx = client.begin_durable(self.config.statement_timeout)?;
        tx.execute(
            "DELETE FROM pqvcs_hosted_store.objects WHERE scope_key=$1 AND (path=$2 OR (path>=$3 AND path<$4))",
            &[&&self.scope_key[..], &base, &lower, &upper],
        )?;
        tx.commit()
    }
}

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

/// Audit payload replay boundary used when a service opens its transaction
/// coordinator after restart. Rows are returned in durable insertion order for
/// one audit subject. Interpreting their payload contract remains the service
/// boundary's responsibility.
pub trait HostedAuditReplay {
    /// Reads the audit payloads recorded for one audit subject in insertion order.
    fn read_audit_payloads(&mut self, subject: &[u8]) -> Result<Vec<Vec<u8>>, StorageFailure>;
}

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
        check_record(subject)?;
        let mut fresh = self.checkout()?;
        let head_row = fresh.query_opt(
            "SELECT revision,fence,state FROM pqvcs_hosted_store.state WHERE scope_key=$1 AND subject=$2",
            &[&&self.scope_key[..], &subject],
        )?;
        let entry_rows = fresh.query(
            "SELECT sequence,payload FROM pqvcs_hosted_store.journal WHERE scope_key=$1 AND subject=$2 ORDER BY sequence ASC",
            &[&&self.scope_key[..], &subject],
        )?;
        let Some(head_row) = head_row else {
            return if entry_rows.is_empty() {
                Ok(None)
            } else {
                Err(CORRUPT)
            };
        };
        let head = StateSnapshot {
            revision: decode_u64(&head_row.get::<_, Vec<u8>>(0))?,
            fence: FenceToken::new(decode_u64(&head_row.get::<_, Vec<u8>>(1))?),
            bytes: head_row.get(2),
        };
        let mut entries = Vec::with_capacity(entry_rows.len());
        for row in entry_rows {
            entries.push(JournalEntry {
                sequence: decode_u64(&row.get::<_, Vec<u8>>(0))?,
                payload: row.get(1),
            });
        }
        Ok(Some(JournalSnapshot { head, entries }))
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

fn build_tls_connector(config: &StoreConfig) -> Result<TlsConnector, StorageFailure> {
    let mut tls_builder = TlsConnector::builder();
    // native-tls 0.2 does not expose a Tlsv13 enum variant; enforce TLS 1.2
    // as the handshake floor and require TLSv1.3 via pg_stat_ssl reread.
    tls_builder.min_protocol_version(Some(Protocol::Tlsv12));
    if let Some(pem) = &config.root_certificate_pem {
        tls_builder.add_root_certificate(Certificate::from_pem(pem).map_err(|_| UNAVAILABLE)?);
    }
    tls_builder.build().map_err(|_| UNAVAILABLE)
}

pub(crate) fn probe_leaf_digest_with(
    parsed: &PgConfig,
    tls_connector: &TlsConnector,
    connect_timeout: Duration,
    statement_timeout: Duration,
    require_loopback: bool,
) -> Result<[u8; 48], StorageFailure> {
    let hosts = parsed.get_hosts();
    let ports = parsed.get_ports();
    if hosts.len() != 1 || ports.len() > 1 {
        return Err(UNAVAILABLE);
    }
    #[cfg_attr(not(unix), allow(irrefutable_let_patterns))]
    let postgres::config::Host::Tcp(host) = &hosts[0] else {
        return Err(UNAVAILABLE);
    };
    let port = ports.first().copied().unwrap_or(5432);
    let mut addresses = (host.as_str(), port)
        .to_socket_addrs()
        .map_err(|_| UNAVAILABLE)?;
    let Some(address) = addresses.next() else {
        return Err(UNAVAILABLE);
    };
    if addresses.next().is_some() || (require_loopback && !address.ip().is_loopback()) {
        return Err(UNAVAILABLE);
    }
    let mut stream =
        TcpStream::connect_timeout(&address, connect_timeout).map_err(|_| UNAVAILABLE)?;
    stream
        .set_read_timeout(Some(statement_timeout))
        .and_then(|()| stream.set_write_timeout(Some(statement_timeout)))
        .map_err(|_| UNAVAILABLE)?;
    stream
        .write_all(&8u32.to_be_bytes())
        .and_then(|()| stream.write_all(&80877103u32.to_be_bytes()))
        .and_then(|()| stream.flush())
        .map_err(|_| UNAVAILABLE)?;
    let mut response = [0u8; 1];
    stream.read_exact(&mut response).map_err(|_| UNAVAILABLE)?;
    if response != *b"S" {
        return Err(UNAVAILABLE);
    }
    let tls = tls_connector
        .connect(host, stream)
        .map_err(|_| UNAVAILABLE)?;
    let certificate = tls
        .peer_certificate()
        .map_err(|_| UNAVAILABLE)?
        .ok_or(UNAVAILABLE)?;
    let der = certificate.to_der().map_err(|_| UNAVAILABLE)?;
    Ok(sha384(&der))
}
impl HostedAuditReplay for PgHostedStore {
    fn read_audit_payloads(&mut self, subject: &[u8]) -> Result<Vec<Vec<u8>>, StorageFailure> {
        check_record(subject)?;
        let mut fresh = self.checkout()?;
        let rows = fresh.query(
            "SELECT payload FROM pqvcs_hosted_store.audit WHERE scope_key=$1 AND subject=$2 ORDER BY audit_id ASC",
            &[&&self.scope_key[..], &subject],
        )?;
        Ok(rows
            .into_iter()
            .map(|row| row.get::<_, Vec<u8>>(0))
            .collect())
    }
}

fn prefix_range_bounds(prefix: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut lower = Vec::with_capacity(prefix.len() + 1);
    lower.extend_from_slice(prefix);
    lower.push(b'/');
    let mut upper = Vec::with_capacity(prefix.len() + 1);
    upper.extend_from_slice(prefix);
    upper.push(b'0');
    (lower, upper)
}

fn check_file(path: &StoragePath) -> Result<(), StorageFailure> {
    if path.is_root() {
        Err(StorageFailure::InvalidPath)
    } else {
        Ok(())
    }
}
fn check_id(v: &[u8]) -> Result<(), StorageFailure> {
    if v.is_empty() || v.len() > MAX_ID_BYTES {
        Err(StorageFailure::BoundsExceeded)
    } else {
        Ok(())
    }
}
fn check_record(v: &[u8]) -> Result<(), StorageFailure> {
    if v.is_empty() || v.len() > MAX_RECORD_BYTES {
        Err(StorageFailure::BoundsExceeded)
    } else {
        Ok(())
    }
}
fn check_outbox(v: &[Vec<u8>]) -> Result<(), StorageFailure> {
    if v.len() > MAX_OUTBOX_ITEMS {
        return Err(StorageFailure::BoundsExceeded);
    }
    let mut total = 0usize;
    for item in v {
        check_record(item)?;
        total = total
            .checked_add(item.len())
            .ok_or(StorageFailure::BoundsExceeded)?;
        if total > MAX_RECORD_BYTES {
            return Err(StorageFailure::BoundsExceeded);
        }
    }
    Ok(())
}
fn decode_u64(bytes: &[u8]) -> Result<u64, StorageFailure> {
    Ok(u64::from_be_bytes(bytes.try_into().map_err(|_| CORRUPT)?))
}
fn decode_digest(bytes: &[u8]) -> Result<[u8; 48], StorageFailure> {
    bytes.try_into().map_err(|_| CORRUPT)
}
fn decode_object_metadata(
    generation: &[u8],
    fence: &[u8],
    digest: &[u8],
) -> Result<(StorageObjectMetadata, [u8; 48]), StorageFailure> {
    Ok((
        StorageObjectMetadata {
            generation: decode_u64(generation)?,
            fence: FenceToken::new(decode_u64(fence)?),
        },
        decode_digest(digest)?,
    ))
}
fn pg_read_at_slice_bounds(offset: u64, requested_len: usize) -> (i32, i32) {
    if requested_len == 0 {
        return (1, 0);
    }
    match offset
        .checked_add(1)
        .and_then(|start| i32::try_from(start).ok())
    {
        Some(start) => {
            let len = i32::try_from(requested_len).unwrap_or(i32::MAX);
            (start, len)
        }
        None => (1, 0),
    }
}
fn finalize_read_at_slice(
    offset: u64,
    total_len: i32,
    slice: &[u8],
    buf: &mut [u8],
) -> Result<usize, StorageFailure> {
    let total_len = u64::try_from(total_len).map_err(|_| CORRUPT)?;
    if offset > total_len {
        return Err(StorageFailure::OutOfRange);
    }
    let remaining = usize::try_from(total_len - offset).unwrap_or(usize::MAX);
    let expected = buf.len().min(remaining);
    if slice.len() != expected {
        return Err(CORRUPT);
    }
    buf[..expected].copy_from_slice(slice);
    Ok(expected)
}
struct ExpectedBatchObject {
    path_bytes: Vec<u8>,
    digest: [u8; 48],
    fence: FenceToken,
}

#[derive(Clone)]
struct ObservedBatchRow {
    path_bytes: Vec<u8>,
    generation: Vec<u8>,
    fence: Vec<u8>,
    digest: Vec<u8>,
}

fn verify_created_batch_metadata(
    expected: &[ExpectedBatchObject],
    observed_rows: &[ObservedBatchRow],
) -> Result<(), StorageFailure> {
    if observed_rows.len() != expected.len() {
        return Err(StorageFailure::Corrupted);
    }
    let mut by_path: BTreeMap<&[u8], (StorageObjectMetadata, [u8; 48])> = BTreeMap::new();
    for row in observed_rows {
        let decoded = decode_object_metadata(&row.generation, &row.fence, &row.digest)?;
        if by_path.insert(row.path_bytes.as_slice(), decoded).is_some() {
            return Err(CORRUPT);
        }
    }
    for entry in expected {
        let Some((metadata, stored_digest)) = by_path.get(entry.path_bytes.as_slice()) else {
            return Err(StorageFailure::Corrupted);
        };
        if *stored_digest != entry.digest
            || metadata.generation != 0
            || metadata.fence != entry.fence
        {
            return Err(StorageFailure::Corrupted);
        }
    }
    Ok(())
}

fn fresh_fence(tx: &mut DurableTx<'_>) -> Result<u64, StorageFailure> {
    let v: i64 = tx
        .query_one("SELECT nextval('pqvcs_hosted_store.fence_seq')", &[])?
        .get(0);
    u64::try_from(v).map_err(|_| StorageFailure::BoundsExceeded)
}
fn sha384(bytes: &[u8]) -> [u8; 48] {
    let hash = digest::digest(&digest::SHA384, bytes);
    let mut out = [0; 48];
    out.copy_from_slice(hash.as_ref());
    out
}
fn verify_leaf_pin(expected: Option<[u8; 48]>, actual: &[u8; 48]) -> Result<(), StorageFailure> {
    if let Some(pin) = expected {
        if actual != &pin {
            return Err(UNAVAILABLE);
        }
    }
    Ok(())
}

fn validate_tls_session(
    ssl: bool,
    protocol_version: Option<String>,
    cipher: Option<String>,
) -> Result<PgTlsSessionObservation, StorageFailure> {
    if !ssl {
        return Err(UNAVAILABLE);
    }
    let protocol_version = protocol_version.ok_or(CORRUPT)?;
    let cipher = cipher.ok_or(CORRUPT)?;
    if protocol_version.is_empty() || cipher.is_empty() {
        return Err(CORRUPT);
    }
    if protocol_version != REQUIRED_TLS_VERSION {
        return Err(UNAVAILABLE);
    }
    Ok(PgTlsSessionObservation {
        ssl,
        protocol_version,
        cipher,
    })
}

fn map_pg_error(error: postgres::Error) -> StorageFailure {
    if error.is_closed() {
        return UNAVAILABLE;
    }
    if let Some(db) = error.as_db_error() {
        return match db.code().code() {
            "23505" => StorageFailure::AlreadyExists,
            "55P03" | "40P01" | "40001" => StorageFailure::Busy,
            "57014" => StorageFailure::Timeout,
            "42501" => StorageFailure::PermissionDenied,
            "53100" | "53200" | "53300" => {
                StorageFailure::Backend(BackendError::new(BackendErrorKind::CapacityExceeded))
            }
            _ => UNAVAILABLE,
        };
    }
    UNAVAILABLE
}

fn encode_chunked_export_manifest(
    total_len: u64,
    whole_digest: [u8; 48],
    chunk_digests: &[[u8; 48]],
) -> Result<Vec<u8>, StorageFailure> {
    let count = u32::try_from(chunk_digests.len()).map_err(|_| StorageFailure::BoundsExceeded)?;
    if count == 0 {
        return Err(StorageFailure::BoundsExceeded);
    }
    let mut out = Vec::with_capacity(
        PG_CHUNKED_EXPORT_TAG.len() + 8 + 48 + 4 + chunk_digests.len().saturating_mul(48),
    );
    out.extend_from_slice(PG_CHUNKED_EXPORT_TAG);
    out.extend_from_slice(&total_len.to_be_bytes());
    out.extend_from_slice(&whole_digest);
    out.extend_from_slice(&count.to_be_bytes());
    for digest in chunk_digests {
        out.extend_from_slice(digest);
    }
    Ok(out)
}

struct ChunkedExportManifest {
    total_len: u64,
    whole_digest: [u8; 48],
    chunk_digests: Vec<[u8; 48]>,
}

fn decode_chunked_export_manifest(bytes: &[u8]) -> Result<ChunkedExportManifest, StorageFailure> {
    let rest = bytes.strip_prefix(PG_CHUNKED_EXPORT_TAG).ok_or(CORRUPT)?;
    if rest.len() < 8 + 48 + 4 {
        return Err(CORRUPT);
    }
    let total_len = u64::from_be_bytes(rest[0..8].try_into().map_err(|_| CORRUPT)?);
    let whole_digest: [u8; 48] = rest[8..56].try_into().map_err(|_| CORRUPT)?;
    let count = u32::from_be_bytes(rest[56..60].try_into().map_err(|_| CORRUPT)?) as usize;
    if count == 0 || rest.len() != 60usize.saturating_add(count.saturating_mul(48)) {
        return Err(CORRUPT);
    }
    let mut chunk_digests = Vec::with_capacity(count);
    for idx in 0..count {
        let start = 60 + idx * 48;
        let digest: [u8; 48] = rest[start..start + 48].try_into().map_err(|_| CORRUPT)?;
        chunk_digests.push(digest);
    }
    Ok(ChunkedExportManifest {
        total_len,
        whole_digest,
        chunk_digests,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_inputs_reject_before_database_access() {
        assert_eq!(check_id(b""), Err(StorageFailure::BoundsExceeded));
        assert_eq!(
            check_id(&[0; MAX_ID_BYTES + 1]),
            Err(StorageFailure::BoundsExceeded)
        );
        assert_eq!(check_record(b""), Err(StorageFailure::BoundsExceeded));
        assert_eq!(
            check_outbox(&vec![vec![1]; MAX_OUTBOX_ITEMS + 1]),
            Err(StorageFailure::BoundsExceeded)
        );
    }
    #[test]
    fn metadata_encoding_is_exact() {
        assert_eq!(decode_u64(&u64::MAX.to_be_bytes()), Ok(u64::MAX));
        assert_eq!(decode_u64(&[0; 7]), Err(CORRUPT));
    }
    #[test]
    fn scope_digest_is_domain_separated() {
        assert_ne!(
            sha384(b"pqvcs/hosted-store/scope/v1\0scope"),
            sha384(b"scope")
        );
    }

    #[test]
    fn schema_serializes_pending_subject_reservations() {
        assert!(SCHEMA_SQL.contains("PRIMARY KEY(scope_key,operation,request_id)"));
        assert!(SCHEMA_SQL.contains("pending_scope_operation_subject"));
    }

    #[test]
    fn schema_defines_append_only_journal_table() {
        assert!(SCHEMA_SQL.contains("CREATE TABLE IF NOT EXISTS pqvcs_hosted_store.journal"));
        assert!(SCHEMA_SQL.contains("PRIMARY KEY(scope_key,subject,sequence)"));
    }

    #[test]
    fn outbox_is_bounded_by_aggregate_bytes() {
        let outbox = vec![
            vec![0; MAX_RECORD_BYTES / 2],
            vec![0; MAX_RECORD_BYTES / 2 + 1],
        ];
        assert_eq!(check_outbox(&outbox), Err(StorageFailure::BoundsExceeded));
    }

    #[test]
    fn tls_session_accepts_tls13() {
        let obs = validate_tls_session(
            true,
            Some("TLSv1.3".to_owned()),
            Some("TLS_AES_256_GCM_SHA384".to_owned()),
        )
        .expect("TLSv1.3 session should be accepted");
        assert!(obs.ssl);
        assert_eq!(obs.protocol_version, "TLSv1.3");
        assert_eq!(obs.cipher, "TLS_AES_256_GCM_SHA384");
    }

    #[test]
    fn tls_session_rejects_tls12_plaintext_and_missing_version() {
        assert_eq!(
            validate_tls_session(
                true,
                Some("TLSv1.2".to_owned()),
                Some("ECDHE-RSA-AES256-GCM-SHA384".to_owned()),
            ),
            Err(UNAVAILABLE)
        );
        assert_eq!(
            validate_tls_session(
                false,
                Some("TLSv1.3".to_owned()),
                Some("TLS_AES_256_GCM_SHA384".to_owned()),
            ),
            Err(UNAVAILABLE)
        );
        assert_eq!(
            validate_tls_session(true, None, Some("TLS_AES_256_GCM_SHA384".to_owned())),
            Err(CORRUPT)
        );
        assert_eq!(
            validate_tls_session(
                true,
                Some(String::new()),
                Some("TLS_AES_256_GCM_SHA384".to_owned()),
            ),
            Err(CORRUPT)
        );
        assert_eq!(
            validate_tls_session(true, Some("TLSv1.3".to_owned()), None),
            Err(CORRUPT)
        );
    }

    #[test]
    fn leaf_pin_verification_fails_closed_on_mismatch() {
        let expected = [0x11; 48];
        let actual = [0x22; 48];
        assert_eq!(verify_leaf_pin(None, &actual), Ok(()));
        assert_eq!(verify_leaf_pin(Some(expected), &expected), Ok(()));
        assert_eq!(verify_leaf_pin(Some(expected), &actual), Err(UNAVAILABLE));
    }

    #[test]
    fn store_config_redacts_leaf_pin_in_debug() {
        let config = StoreConfig::new("host=127.0.0.1 dbname=test")
            .expect("valid config")
            .with_leaf_certificate_pin([0xAA; 48]);
        let rendered = format!("{config:?}");
        assert!(rendered.contains("<configured>"));
        assert!(!rendered.contains("aa"));
        assert!(rendered.contains("pool_max_size"));
        assert!(rendered.contains("probe_cache_ttl"));
    }

    #[test]
    fn store_config_validates_pool_bounds() {
        let base = StoreConfig::new("host=127.0.0.1 dbname=test").expect("valid config");
        assert_eq!(
            base.clone().with_pool_max_size(0).unwrap_err(),
            StoreConfigError::Invalid
        );
        assert_eq!(
            base.clone()
                .with_pool_checkout_timeout(Duration::ZERO)
                .unwrap_err(),
            StoreConfigError::Invalid
        );
        assert_eq!(
            base.clone()
                .with_pool_idle_timeout(Duration::ZERO)
                .unwrap_err(),
            StoreConfigError::Invalid
        );
        let configured = base
            .with_pool_max_size(4)
            .expect("valid max_size")
            .with_pool_checkout_timeout(Duration::from_secs(3))
            .expect("valid checkout timeout")
            .with_pool_idle_timeout(Duration::from_secs(30))
            .expect("valid idle timeout")
            .with_probe_cache_ttl(Duration::from_secs(2));
        assert_eq!(configured.pool_max_size, 4);
        assert_eq!(configured.pool_checkout_timeout, Duration::from_secs(3));
        assert_eq!(configured.pool_idle_timeout, Duration::from_secs(30));
        assert_eq!(configured.probe_cache_ttl, Duration::from_secs(2));
    }

    #[test]
    fn store_new_pre_parses_pg_config_and_tls_connector() {
        let repo = pqvcs_wire::hosted_enrollment::HostedRepositoryIdentity::new(
            [1u8; 16],
            1,
            b"sha-384".to_vec(),
            b"ml-dsa-65".to_vec(),
        )
        .expect("valid repo identity");
        let scope = HostedScope::new([2u8; 16], repo, [3u8; 16], [4u8; 16], b"main".to_vec())
            .expect("valid scope");
        let valid = StoreConfig::new("host=127.0.0.1 port=5432 dbname=test user=pqvcs")
            .expect("valid config");
        let store = PgHostedStore::new(valid, scope.clone()).expect("valid store construction");
        assert_eq!(store.pool_stats(), PoolStats::default());

        let bad_conn = StoreConfig::new("not a valid === pg config").expect("non-empty");
        assert_eq!(
            PgHostedStore::new(bad_conn, scope.clone()).unwrap_err(),
            UNAVAILABLE
        );

        let bad_pem = StoreConfig::new("host=127.0.0.1 dbname=test")
            .expect("valid config")
            .with_root_certificate_pem(b"not-a-pem-cert".to_vec());
        assert_eq!(PgHostedStore::new(bad_pem, scope).unwrap_err(), UNAVAILABLE);
    }

    #[test]
    fn read_at_slice_bounds_use_one_based_pg_indices_and_handle_overflow() {
        assert_eq!(pg_read_at_slice_bounds(0, 8192), (1, 8192));
        assert_eq!(pg_read_at_slice_bounds(8192, 4096), (8193, 4096));
        assert_eq!(pg_read_at_slice_bounds(0, 0), (1, 0));
        assert_eq!(pg_read_at_slice_bounds(123, 0), (1, 0));
        assert_eq!(
            pg_read_at_slice_bounds(u64::from(i32::MAX as u32 - 1), 16),
            (i32::MAX, 16)
        );
        // offset >= i32::MAX overflows 1-based INT4 start; pass (1, 0) so
        // PostgreSQL still checks existence (NotFound) without fetching body bytes.
        assert_eq!(
            pg_read_at_slice_bounds(u64::from(i32::MAX as u32), 16),
            (1, 0)
        );
        assert_eq!(
            pg_read_at_slice_bounds(u64::from(i32::MAX as u32) + 1, 16),
            (1, 0)
        );
        assert_eq!(pg_read_at_slice_bounds(u64::MAX, 16), (1, 0));
        assert_eq!(pg_read_at_slice_bounds(0, usize::MAX), (1, i32::MAX));
    }

    #[test]
    fn finalize_read_at_slice_handles_ranges_eof_out_of_range_and_corruption() {
        let mut buf = [0u8; 4];
        assert_eq!(finalize_read_at_slice(2, 10, b"cdef", &mut buf), Ok(4));
        assert_eq!(&buf, b"cdef");

        // Short read at tail.
        let mut tail = [0u8; 8];
        assert_eq!(finalize_read_at_slice(7, 10, b"hij", &mut tail), Ok(3));
        assert_eq!(&tail[..3], b"hij");

        // EOF probe (offset == total_len) with non-empty and empty buffers.
        let mut probe = [0xFFu8; 1];
        assert_eq!(finalize_read_at_slice(10, 10, b"", &mut probe), Ok(0));
        assert_eq!(probe, [0xFF]);
        assert_eq!(finalize_read_at_slice(10, 10, b"", &mut []), Ok(0));

        // Zero-length buffer within bounds.
        assert_eq!(finalize_read_at_slice(3, 10, b"", &mut []), Ok(0));

        // Out-of-range offsets including > i32::MAX.
        assert_eq!(
            finalize_read_at_slice(11, 10, b"", &mut probe),
            Err(StorageFailure::OutOfRange)
        );
        assert_eq!(
            finalize_read_at_slice(u64::from(i32::MAX as u32) + 5, 10, b"", &mut probe),
            Err(StorageFailure::OutOfRange)
        );
        assert_eq!(
            finalize_read_at_slice(u64::MAX, 10, b"", &mut probe),
            Err(StorageFailure::OutOfRange)
        );

        // Negative total_len or mismatched slice length from backend.
        assert_eq!(finalize_read_at_slice(0, -1, b"", &mut probe), Err(CORRUPT));
        assert_eq!(
            finalize_read_at_slice(0, 10, b"ab", &mut [0u8; 4]),
            Err(CORRUPT)
        );
    }

    #[test]
    fn object_metadata_decoding_validates_generation_fence_and_digest() {
        let digest = sha384(b"payload");
        let (meta, decoded_digest) =
            decode_object_metadata(&42u64.to_be_bytes(), &99u64.to_be_bytes(), &digest)
                .expect("valid metadata should decode");
        assert_eq!(meta.generation, 42);
        assert_eq!(meta.fence, FenceToken::new(99));
        assert_eq!(decoded_digest, digest);

        assert_eq!(
            decode_object_metadata(&[0; 7], &99u64.to_be_bytes(), &digest),
            Err(CORRUPT)
        );
        assert_eq!(
            decode_object_metadata(&42u64.to_be_bytes(), &[0; 9], &digest),
            Err(CORRUPT)
        );
        assert_eq!(
            decode_object_metadata(&42u64.to_be_bytes(), &99u64.to_be_bytes(), &[0; 47]),
            Err(CORRUPT)
        );
    }

    #[test]
    fn read_at_and_metadata_reject_bounds_and_root_path_before_db() {
        let config = StoreConfig::with_limits(
            "host=127.0.0.1 dbname=test",
            Duration::from_secs(1),
            Duration::from_secs(1),
            64,
            16,
        )
        .expect("valid config");
        let repository = pqvcs_wire::hosted_enrollment::HostedRepositoryIdentity::new(
            [0x11; 16],
            1,
            b"sha-384".to_vec(),
            b"slh-dsa".to_vec(),
        )
        .expect("valid repository identity");
        let scope = HostedScope::new(
            [0x22; 16],
            repository,
            [0x33; 16],
            [0x44; 16],
            b"refs/heads/main".to_vec(),
        )
        .expect("valid scope");
        let mut store = PgHostedStore::new(config, scope).expect("valid store");

        let mut oversized = [0u8; 17];
        assert_eq!(
            store.read_at(&StoragePath::root(), 0, &mut oversized),
            Err(StorageFailure::BoundsExceeded)
        );
        let mut small = [0u8; 8];
        assert_eq!(
            store.read_at(&StoragePath::root(), 0, &mut small),
            Err(StorageFailure::InvalidPath)
        );
        assert_eq!(
            store.stat(&StoragePath::root()),
            Err(StorageFailure::InvalidPath)
        );
        assert_eq!(
            store.object_metadata(&StoragePath::root()),
            Err(StorageFailure::InvalidPath)
        );
    }

    #[test]
    fn prefix_range_bounds_match_only_nested_paths_and_exclude_siblings() {
        let prefix = b"ledger";
        let (lower, upper) = prefix_range_bounds(prefix);
        assert_eq!(lower, b"ledger/");
        assert_eq!(upper, b"ledger0");
        assert!(prefix.as_slice() < lower.as_slice());
        assert!(lower < upper);

        let in_range = |path: &[u8]| path >= lower.as_slice() && path < upper.as_slice();
        let matches_union = |path: &[u8]| path == prefix || in_range(path);

        // Exact match is handled solely by the equality branch (disjoint from range).
        assert!(!in_range(b"ledger"));
        assert!(matches_union(b"ledger"));

        // Nested paths under `prefix/` fall strictly within [lower, upper).
        for nested in [
            b"ledger/a".as_slice(),
            b"ledger/a/b",
            b"ledger/-",
            b"ledger/.hidden",
            b"ledger/0",
            b"ledger/zzz",
        ] {
            assert!(
                in_range(nested),
                "expected nested path in range: {nested:?}"
            );
            assert!(matches_union(nested));
        }

        // Sibling paths with bytes below 0x2f ('/') or at/above 0x30 ('0') are excluded.
        for sibling in [
            b"ledge".as_slice(),
            b"ledger-1",
            b"ledger.bak",
            b"ledger0",
            b"ledger0/a",
            b"ledger_other",
        ] {
            assert!(
                !in_range(sibling),
                "expected sibling path excluded from range: {sibling:?}"
            );
            assert!(
                !matches_union(sibling),
                "expected sibling path excluded from union: {sibling:?}"
            );
        }
    }

    #[test]
    fn list_prefix_non_empty_query_uses_sargable_range_scan() {
        assert!(!LIST_PREFIX_NON_EMPTY_SQL.contains("substring("));
        assert!(LIST_PREFIX_NON_EMPTY_SQL.contains("UNION ALL"));
        assert!(LIST_PREFIX_NON_EMPTY_SQL.contains("scope_key=$1 AND path=$2"));
        assert!(LIST_PREFIX_NON_EMPTY_SQL
            .contains("scope_key=$1 AND path>=$3 AND path<$4 ORDER BY path LIMIT $5"));
    }

    #[test]
    fn schema_drops_duplicate_objects_scope_path_index() {
        assert!(SCHEMA_SQL.contains("PRIMARY KEY(scope_key,path)"));
        assert!(!SCHEMA_SQL.contains("CREATE INDEX IF NOT EXISTS objects_scope_path"));
        assert!(SCHEMA_SQL.contains("DROP INDEX IF EXISTS pqvcs_hosted_store.objects_scope_path;"));
    }

    #[test]
    fn chunked_export_manifest_roundtrip_and_corruption_rejection() {
        let whole = sha384(b"whole-export-payload");
        let c0 = sha384(b"chunk-0");
        let c1 = sha384(b"chunk-1");
        let manifest = encode_chunked_export_manifest(67_108_864, whole, &[c0, c1]).unwrap();
        assert!(manifest.starts_with(PG_CHUNKED_EXPORT_TAG));
        let decoded = decode_chunked_export_manifest(&manifest).unwrap();
        assert_eq!(decoded.total_len, 67_108_864);
        assert_eq!(decoded.whole_digest, whole);
        assert_eq!(decoded.chunk_digests, vec![c0, c1]);

        let mut truncated = manifest.clone();
        truncated.pop();
        assert!(decode_chunked_export_manifest(&truncated).is_err());

        let mut trailing = manifest;
        trailing.push(0);
        assert!(decode_chunked_export_manifest(&trailing).is_err());
    }

    #[test]
    fn create_exclusive_batch_validates_inputs_before_database_access() {
        let config = StoreConfig::with_limits(
            "host=127.0.0.1 dbname=test",
            Duration::from_secs(1),
            Duration::from_secs(1),
            8,
            16,
        )
        .expect("valid config");
        let repository = pqvcs_wire::hosted_enrollment::HostedRepositoryIdentity::new(
            [0x11; 16],
            1,
            b"sha-384".to_vec(),
            b"slh-dsa".to_vec(),
        )
        .expect("valid repository identity");
        let scope = HostedScope::new(
            [0x22; 16],
            repository,
            [0x33; 16],
            [0x44; 16],
            b"refs/heads/main".to_vec(),
        )
        .expect("valid scope");
        let mut store = PgHostedStore::new(config, scope).expect("valid store");

        // Empty batch returns immediately with no DB checkout.
        assert_eq!(store.create_exclusive_batch(&[]), Ok(Vec::new()));
        assert_eq!(store.pool_stats().pool_checkouts, 0);

        // Root path rejected before DB access.
        let valid_path = StoragePath::parse(b"objects/a").expect("valid path");
        let root = StoragePath::root();
        assert_eq!(
            store.create_exclusive_batch(&[(&valid_path, b"ok"), (&root, b"ok")]),
            Err(StorageFailure::InvalidPath)
        );
        assert_eq!(store.pool_stats().pool_checkouts, 0);

        // Oversized payload rejected before DB access.
        assert_eq!(
            store.create_exclusive_batch(&[(&valid_path, b"123456789")]),
            Err(StorageFailure::BoundsExceeded)
        );
        assert_eq!(store.pool_stats().pool_checkouts, 0);
    }

    #[test]
    fn verify_created_batch_metadata_checks_all_rows_in_one_query() {
        assert!(VERIFY_CREATED_BATCH_SQL.contains("path = ANY($2::bytea[])"));

        let d1 = sha384(b"object-one");
        let d2 = sha384(b"object-two");
        let expected = vec![
            ExpectedBatchObject {
                path_bytes: b"objects/1".to_vec(),
                digest: d1,
                fence: FenceToken::new(11),
            },
            ExpectedBatchObject {
                path_bytes: b"objects/2".to_vec(),
                digest: d2,
                fence: FenceToken::new(12),
            },
        ];
        let observed = vec![
            ObservedBatchRow {
                path_bytes: b"objects/2".to_vec(),
                generation: 0u64.to_be_bytes().to_vec(),
                fence: 12u64.to_be_bytes().to_vec(),
                digest: d2.to_vec(),
            },
            ObservedBatchRow {
                path_bytes: b"objects/1".to_vec(),
                generation: 0u64.to_be_bytes().to_vec(),
                fence: 11u64.to_be_bytes().to_vec(),
                digest: d1.to_vec(),
            },
        ];
        assert_eq!(verify_created_batch_metadata(&expected, &observed), Ok(()));

        // Missing row fails closed.
        assert_eq!(
            verify_created_batch_metadata(&expected, &observed[..1]),
            Err(StorageFailure::Corrupted)
        );

        // Digest mismatch fails closed.
        let mut wrong_digest = observed.clone();
        wrong_digest[0].digest[0] ^= 0xFF;
        assert_eq!(
            verify_created_batch_metadata(&expected, &wrong_digest),
            Err(StorageFailure::Corrupted)
        );

        // Nonzero generation fails closed.
        let mut wrong_gen = observed.clone();
        wrong_gen[0].generation = 1u64.to_be_bytes().to_vec();
        assert_eq!(
            verify_created_batch_metadata(&expected, &wrong_gen),
            Err(StorageFailure::Corrupted)
        );

        // Fence mismatch fails closed.
        let mut wrong_fence = observed.clone();
        wrong_fence[0].fence = 99u64.to_be_bytes().to_vec();
        assert_eq!(
            verify_created_batch_metadata(&expected, &wrong_fence),
            Err(StorageFailure::Corrupted)
        );

        // Duplicate row path fails closed.
        let dup = vec![observed[0].clone(), observed[0].clone()];
        assert_eq!(verify_created_batch_metadata(&expected, &dup), Err(CORRUPT));
    }
}
