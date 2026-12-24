//! Bounded synchronous PostgreSQL connection pool with cached primary/standby probes.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use native_tls::TlsConnector;
use postgres::types::ToSql;
use postgres::{Client, Config as PgConfig, Row};
use postgres_native_tls::MakeTlsConnector;
use pqvcs_server_error::StorageFailure;

use crate::{map_pg_error, probe_leaf_digest_with, verify_leaf_pin, UNAVAILABLE};

/// Default maximum number of pooled PostgreSQL connections per store instance.
pub const DEFAULT_POOL_MAX_SIZE: usize = 8;
/// Default maximum time to wait for a pooled connection checkout.
pub const DEFAULT_POOL_CHECKOUT_TIMEOUT: Duration = Duration::from_secs(5);
/// Default idle duration after which unused pooled connections are evicted.
pub const DEFAULT_POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Default TTL for caching a healthy primary and synchronous-standby probe.
pub const DEFAULT_PROBE_CACHE_TTL: Duration = Duration::from_secs(2);

pub(crate) const COMBINED_PROBE_SQL: &str = "\
SELECT \
    current_setting('synchronous_standby_names'), \
    EXISTS(SELECT 1 FROM pg_stat_replication WHERE state='streaming' AND sync_state IN ('sync','quorum')), \
    NOT pg_is_in_recovery()";

/// Read-only runtime counters for a [`crate::PgHostedStore`] connection pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PoolStats {
    /// Total PostgreSQL TLS connections opened by this store's pool.
    pub connections_opened: u64,
    /// Total pooled connections discarded due to errors, closure, or idle eviction.
    pub connections_discarded: u64,
    /// Total connection checkouts completed from the pool.
    pub pool_checkouts: u64,
    /// Total checkouts satisfied by reusing an existing idle pooled connection.
    pub pool_reuses: u64,
    /// Total combined replication/primary probe queries executed.
    pub probe_executions: u64,
    /// Total checkouts that reused a cached healthy probe result within TTL.
    pub probe_cache_hits: u64,
    /// Total SQL round-trips executed through pooled clients and transactions.
    pub sql_round_trips: u64,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct PoolSettings {
    pub(crate) max_size: usize,
    pub(crate) checkout_timeout: Duration,
    pub(crate) idle_timeout: Duration,
    pub(crate) probe_cache_ttl: Duration,
}

impl Default for PoolSettings {
    fn default() -> Self {
        Self {
            max_size: DEFAULT_POOL_MAX_SIZE,
            checkout_timeout: DEFAULT_POOL_CHECKOUT_TIMEOUT,
            idle_timeout: DEFAULT_POOL_IDLE_TIMEOUT,
            probe_cache_ttl: DEFAULT_PROBE_CACHE_TTL,
        }
    }
}

#[derive(Default)]
struct PoolMetrics {
    connections_opened: AtomicU64,
    connections_discarded: AtomicU64,
    pool_checkouts: AtomicU64,
    pool_reuses: AtomicU64,
    probe_executions: AtomicU64,
    probe_cache_hits: AtomicU64,
    sql_round_trips: AtomicU64,
}

impl PoolMetrics {
    fn snapshot(&self) -> PoolStats {
        PoolStats {
            connections_opened: self.connections_opened.load(Ordering::Relaxed),
            connections_discarded: self.connections_discarded.load(Ordering::Relaxed),
            pool_checkouts: self.pool_checkouts.load(Ordering::Relaxed),
            pool_reuses: self.pool_reuses.load(Ordering::Relaxed),
            probe_executions: self.probe_executions.load(Ordering::Relaxed),
            probe_cache_hits: self.probe_cache_hits.load(Ordering::Relaxed),
            sql_round_trips: self.sql_round_trips.load(Ordering::Relaxed),
        }
    }
}

trait ManagedConn {
    fn is_closed(&self) -> bool;
}

impl ManagedConn for Client {
    fn is_closed(&self) -> bool {
        Client::is_closed(self)
    }
}

trait ConnBackend: Send + Sync {
    type Conn: ManagedConn;

    fn connect(&self) -> Result<Self::Conn, StorageFailure>;
    fn probe(&self, conn: &mut Self::Conn) -> Result<(), StorageFailure>;
}

struct IdleEntry<C> {
    conn: C,
    last_used: Instant,
}

struct PoolState<C> {
    idle: VecDeque<IdleEntry<C>>,
    active: usize,
    creating: usize,
    probe_healthy_at: Option<Instant>,
}

impl<C> PoolState<C> {
    fn new() -> Self {
        Self {
            idle: VecDeque::new(),
            active: 0,
            creating: 0,
            probe_healthy_at: None,
        }
    }

    fn total_in_flight(&self) -> usize {
        self.idle.len() + self.active + self.creating
    }
}

struct PoolCore<B: ConnBackend> {
    backend: B,
    settings: PoolSettings,
    state: Mutex<PoolState<B::Conn>>,
    condvar: Condvar,
    metrics: PoolMetrics,
}

impl<B: ConnBackend> PoolCore<B> {
    fn new(backend: B, settings: PoolSettings) -> Self {
        Self {
            backend,
            settings,
            state: Mutex::new(PoolState::new()),
            condvar: Condvar::new(),
            metrics: PoolMetrics::default(),
        }
    }

    fn max_size(&self) -> usize {
        self.settings.max_size
    }

    fn stats(&self) -> PoolStats {
        self.metrics.snapshot()
    }

    fn record_round_trip(&self) {
        self.metrics.sql_round_trips.fetch_add(1, Ordering::Relaxed);
    }

    fn invalidate_probe_cache(&self) {
        let mut state = self.lock_state();
        state.probe_healthy_at = None;
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, PoolState<B::Conn>> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn probe_cache_valid(&self, cached_at: Option<Instant>, now: Instant) -> bool {
        if self.settings.probe_cache_ttl.is_zero() {
            return false;
        }
        cached_at
            .is_some_and(|at| now.saturating_duration_since(at) < self.settings.probe_cache_ttl)
    }

    fn checkout(self: &Arc<Self>) -> Result<PooledGuard<B>, StorageFailure> {
        let deadline = Instant::now() + self.settings.checkout_timeout;
        loop {
            let mut expired = Vec::new();
            enum Action<C> {
                Reuse { conn: C, need_probe: bool },
                CreateNew,
            }

            let action = {
                let mut state = self.lock_state();
                let now = Instant::now();

                // Evict idle connections that exceeded idle_timeout (oldest at front).
                while let Some(front) = state.idle.front() {
                    if now.saturating_duration_since(front.last_used) >= self.settings.idle_timeout
                    {
                        if let Some(entry) = state.idle.pop_front() {
                            expired.push(entry.conn);
                            self.metrics
                                .connections_discarded
                                .fetch_add(1, Ordering::Relaxed);
                        }
                    } else {
                        break;
                    }
                }

                // Try reusing the warmest idle connection (LIFO).
                let mut reused = None;
                while let Some(entry) = state.idle.pop_back() {
                    if entry.conn.is_closed() {
                        expired.push(entry.conn);
                        state.probe_healthy_at = None;
                        self.metrics
                            .connections_discarded
                            .fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    state.active += 1;
                    let need_probe = !self.probe_cache_valid(state.probe_healthy_at, now);
                    reused = Some(Action::Reuse {
                        conn: entry.conn,
                        need_probe,
                    });
                    break;
                }

                if let Some(action) = reused {
                    Some(action)
                } else if state.total_in_flight() < self.settings.max_size {
                    state.creating += 1;
                    Some(Action::CreateNew)
                } else {
                    let remaining = deadline.saturating_duration_since(now);
                    if remaining.is_zero() {
                        drop(state);
                        drop(expired);
                        return Err(StorageFailure::Timeout);
                    }
                    let (_guard, wait_res) = self
                        .condvar
                        .wait_timeout(state, remaining)
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    if wait_res.timed_out() {
                        drop(_guard);
                        drop(expired);
                        return Err(StorageFailure::Timeout);
                    }
                    None
                }
            };

            // Drop any evicted/closed connections outside the mutex.
            drop(expired);

            let Some(action) = action else {
                continue;
            };

            match action {
                Action::Reuse {
                    mut conn,
                    need_probe,
                } => {
                    if need_probe {
                        self.metrics
                            .probe_executions
                            .fetch_add(1, Ordering::Relaxed);
                        self.record_round_trip();
                        if let Err(err) = self.backend.probe(&mut conn) {
                            self.discard_active();
                            self.invalidate_probe_cache();
                            drop(conn);
                            return Err(err);
                        }
                        let mut state = self.lock_state();
                        state.probe_healthy_at = Some(Instant::now());
                    } else {
                        self.metrics
                            .probe_cache_hits
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    self.metrics.pool_checkouts.fetch_add(1, Ordering::Relaxed);
                    self.metrics.pool_reuses.fetch_add(1, Ordering::Relaxed);
                    return Ok(PooledGuard {
                        pool: Arc::clone(self),
                        conn: Some(conn),
                        broken: false,
                    });
                }
                Action::CreateNew => {
                    let mut conn = match self.backend.connect() {
                        Ok(conn) => {
                            self.metrics
                                .connections_opened
                                .fetch_add(1, Ordering::Relaxed);
                            conn
                        }
                        Err(err) => {
                            self.finish_creating_failed();
                            return Err(err);
                        }
                    };
                    self.metrics
                        .probe_executions
                        .fetch_add(1, Ordering::Relaxed);
                    self.record_round_trip();
                    if let Err(err) = self.backend.probe(&mut conn) {
                        self.finish_creating_failed();
                        self.metrics
                            .connections_discarded
                            .fetch_add(1, Ordering::Relaxed);
                        drop(conn);
                        return Err(err);
                    }
                    {
                        let mut state = self.lock_state();
                        state.creating -= 1;
                        state.active += 1;
                        state.probe_healthy_at = Some(Instant::now());
                    }
                    self.metrics.pool_checkouts.fetch_add(1, Ordering::Relaxed);
                    return Ok(PooledGuard {
                        pool: Arc::clone(self),
                        conn: Some(conn),
                        broken: false,
                    });
                }
            }
        }
    }

    fn finish_creating_failed(&self) {
        let mut state = self.lock_state();
        state.creating = state.creating.saturating_sub(1);
        state.probe_healthy_at = None;
        self.condvar.notify_one();
    }

    fn discard_active(&self) {
        let mut state = self.lock_state();
        state.active = state.active.saturating_sub(1);
        self.metrics
            .connections_discarded
            .fetch_add(1, Ordering::Relaxed);
        self.condvar.notify_one();
    }

    fn release(&self, conn: B::Conn, broken: bool) {
        if broken || conn.is_closed() {
            let mut state = self.lock_state();
            state.active = state.active.saturating_sub(1);
            state.probe_healthy_at = None;
            self.metrics
                .connections_discarded
                .fetch_add(1, Ordering::Relaxed);
            self.condvar.notify_one();
            drop(state);
            drop(conn);
            return;
        }
        let mut state = self.lock_state();
        state.active = state.active.saturating_sub(1);
        state.idle.push_back(IdleEntry {
            conn,
            last_used: Instant::now(),
        });
        self.condvar.notify_one();
    }
}

struct PooledGuard<B: ConnBackend> {
    pool: Arc<PoolCore<B>>,
    conn: Option<B::Conn>,
    broken: bool,
}

impl<B: ConnBackend> PooledGuard<B> {
    fn mark_broken(&mut self) {
        self.broken = true;
        self.pool.invalidate_probe_cache();
    }

    fn is_broken(&self) -> bool {
        self.broken
    }

    fn conn_mut(&mut self) -> &mut B::Conn {
        self.conn
            .as_mut()
            .expect("pooled connection present until drop")
    }
}

impl<B: ConnBackend> Drop for PooledGuard<B> {
    fn drop(&mut self) {
        if let Some(conn) = self.conn.take() {
            self.pool.release(conn, self.broken);
        }
    }
}

pub(crate) struct PgBackend {
    pg_config: PgConfig,
    tls_connector: TlsConnector,
    leaf_certificate_pin: Option<[u8; 48]>,
    connect_timeout: Duration,
    statement_timeout: Duration,
}

impl PgBackend {
    pub(crate) fn new(
        pg_config: PgConfig,
        tls_connector: TlsConnector,
        leaf_certificate_pin: Option<[u8; 48]>,
        connect_timeout: Duration,
        statement_timeout: Duration,
    ) -> Self {
        Self {
            pg_config,
            tls_connector,
            leaf_certificate_pin,
            connect_timeout,
            statement_timeout,
        }
    }

    pub(crate) fn pg_config(&self) -> &PgConfig {
        &self.pg_config
    }

    pub(crate) fn tls_connector(&self) -> &TlsConnector {
        &self.tls_connector
    }

    pub(crate) fn connect_unpooled(&self) -> Result<Client, StorageFailure> {
        let mut client = self.connect()?;
        self.probe(&mut client)?;
        Ok(client)
    }
}

impl ConnBackend for PgBackend {
    type Conn = Client;

    fn connect(&self) -> Result<Client, StorageFailure> {
        if self.leaf_certificate_pin.is_some() {
            let leaf_digest = probe_leaf_digest_with(
                &self.pg_config,
                &self.tls_connector,
                self.connect_timeout,
                self.statement_timeout,
                false,
            )?;
            verify_leaf_pin(self.leaf_certificate_pin, &leaf_digest)?;
        }
        self.pg_config
            .connect(MakeTlsConnector::new(self.tls_connector.clone()))
            .map_err(map_pg_error)
    }

    fn probe(&self, client: &mut Client) -> Result<(), StorageFailure> {
        let row = client
            .query_one(COMBINED_PROBE_SQL, &[])
            .map_err(map_pg_error)?;
        let standby_names: String = row.get(0);
        let standby_ready: bool = row.get(1);
        let is_primary: bool = row.get(2);
        if standby_names.trim().is_empty() || !standby_ready || !is_primary {
            return Err(UNAVAILABLE);
        }
        Ok(())
    }
}

/// Bounded pool of authenticated TLS PostgreSQL connections.
#[derive(Clone)]
pub(crate) struct ConnectionPool {
    core: Arc<PoolCore<PgBackend>>,
}

impl ConnectionPool {
    pub(crate) fn new(backend: PgBackend, settings: PoolSettings) -> Self {
        Self {
            core: Arc::new(PoolCore::new(backend, settings)),
        }
    }

    pub(crate) fn max_size(&self) -> usize {
        self.core.max_size()
    }

    pub(crate) fn stats(&self) -> PoolStats {
        self.core.stats()
    }

    pub(crate) fn pg_config(&self) -> &PgConfig {
        self.core.backend.pg_config()
    }

    pub(crate) fn tls_connector(&self) -> &TlsConnector {
        self.core.backend.tls_connector()
    }

    pub(crate) fn checkout(&self) -> Result<PooledClient, StorageFailure> {
        let guard = self.core.checkout()?;
        Ok(PooledClient { guard })
    }

    /// Opens a brand-new unpooled TLS connection with a live probe for TLS audit diagnostics.
    pub(crate) fn connect_fresh_unpooled(&self) -> Result<Client, StorageFailure> {
        self.core.backend.connect_unpooled()
    }
}

/// Checked-out pooled PostgreSQL client that invalidates the probe cache and
/// discards the connection on any backend or closed-socket error.
pub(crate) struct PooledClient {
    guard: PooledGuard<PgBackend>,
}

impl PooledClient {
    fn handle_error(&mut self, error: postgres::Error) -> StorageFailure {
        self.guard.mark_broken();
        map_pg_error(error)
    }

    pub(crate) fn query(
        &mut self,
        query: &str,
        params: &[&(dyn ToSql + Sync)],
    ) -> Result<Vec<Row>, StorageFailure> {
        self.guard.pool.record_round_trip();
        self.guard
            .conn_mut()
            .query(query, params)
            .map_err(|e| self.handle_error(e))
    }

    pub(crate) fn query_one(
        &mut self,
        query: &str,
        params: &[&(dyn ToSql + Sync)],
    ) -> Result<Row, StorageFailure> {
        self.guard.pool.record_round_trip();
        self.guard
            .conn_mut()
            .query_one(query, params)
            .map_err(|e| self.handle_error(e))
    }

    pub(crate) fn query_opt(
        &mut self,
        query: &str,
        params: &[&(dyn ToSql + Sync)],
    ) -> Result<Option<Row>, StorageFailure> {
        self.guard.pool.record_round_trip();
        self.guard
            .conn_mut()
            .query_opt(query, params)
            .map_err(|e| self.handle_error(e))
    }

    pub(crate) fn execute(
        &mut self,
        query: &str,
        params: &[&(dyn ToSql + Sync)],
    ) -> Result<u64, StorageFailure> {
        self.guard.pool.record_round_trip();
        self.guard
            .conn_mut()
            .execute(query, params)
            .map_err(|e| self.handle_error(e))
    }

    pub(crate) fn batch_execute(&mut self, query: &str) -> Result<(), StorageFailure> {
        self.guard.pool.record_round_trip();
        self.guard
            .conn_mut()
            .batch_execute(query)
            .map_err(|e| self.handle_error(e))
    }

    /// Starts a plain transaction (used for schema installation).
    pub(crate) fn begin(&mut self) -> Result<DurableTx<'_>, StorageFailure> {
        self.batch_execute("BEGIN")?;
        Ok(DurableTx {
            client: self,
            finished: false,
        })
    }

    /// Starts a durable transaction with `synchronous_commit = 'remote_apply'`
    /// and `statement_timeout` configured in a single SQL round-trip.
    pub(crate) fn begin_durable(
        &mut self,
        timeout: Duration,
    ) -> Result<DurableTx<'_>, StorageFailure> {
        let sql = durable_begin_sql(timeout);
        self.batch_execute(&sql)?;
        Ok(DurableTx {
            client: self,
            finished: false,
        })
    }

    /// Starts a read-only `REPEATABLE READ` transaction with `statement_timeout`
    /// configured in a single SQL round-trip for consistent multi-query reads.
    pub(crate) fn begin_repeatable_read_only(
        &mut self,
        timeout: Duration,
    ) -> Result<DurableTx<'_>, StorageFailure> {
        let sql = repeatable_read_only_begin_sql(timeout);
        self.batch_execute(&sql)?;
        Ok(DurableTx {
            client: self,
            finished: false,
        })
    }
}

pub(crate) fn durable_begin_sql(timeout: Duration) -> String {
    let millis = timeout.as_millis().min(u128::from(u32::MAX));
    format!(
        "BEGIN; SET LOCAL synchronous_commit='remote_apply'; SET LOCAL statement_timeout={millis}"
    )
}

pub(crate) fn repeatable_read_only_begin_sql(timeout: Duration) -> String {
    let millis = timeout.as_millis().min(u128::from(u32::MAX));
    format!(
        "BEGIN ISOLATION LEVEL REPEATABLE READ, READ ONLY; SET LOCAL statement_timeout={millis}"
    )
}

/// Active PostgreSQL transaction on a [`PooledClient`] that rolls back on drop
/// if not committed and discards broken connections automatically.
pub(crate) struct DurableTx<'a> {
    client: &'a mut PooledClient,
    finished: bool,
}

impl DurableTx<'_> {
    pub(crate) fn query(
        &mut self,
        query: &str,
        params: &[&(dyn ToSql + Sync)],
    ) -> Result<Vec<Row>, StorageFailure> {
        self.client.query(query, params)
    }

    pub(crate) fn query_one(
        &mut self,
        query: &str,
        params: &[&(dyn ToSql + Sync)],
    ) -> Result<Row, StorageFailure> {
        self.client.query_one(query, params)
    }

    pub(crate) fn query_opt(
        &mut self,
        query: &str,
        params: &[&(dyn ToSql + Sync)],
    ) -> Result<Option<Row>, StorageFailure> {
        self.client.query_opt(query, params)
    }

    pub(crate) fn execute(
        &mut self,
        query: &str,
        params: &[&(dyn ToSql + Sync)],
    ) -> Result<u64, StorageFailure> {
        self.client.execute(query, params)
    }

    pub(crate) fn batch_execute(&mut self, query: &str) -> Result<(), StorageFailure> {
        self.client.batch_execute(query)
    }

    pub(crate) fn commit(mut self) -> Result<(), StorageFailure> {
        self.finished = true;
        self.client.batch_execute("COMMIT")
    }
}

impl Drop for DurableTx<'_> {
    fn drop(&mut self) {
        if !self.finished && !self.client.guard.is_broken() {
            let _ = self.client.batch_execute("ROLLBACK");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    use std::thread;

    struct MockConn {
        id: u64,
        closed: Arc<AtomicBool>,
    }

    impl ManagedConn for MockConn {
        fn is_closed(&self) -> bool {
            self.closed.load(Ordering::SeqCst)
        }
    }

    struct MockBackend {
        next_id: AtomicU64,
        probe_ok: AtomicBool,
        connect_ok: AtomicBool,
        closed_flags: Mutex<Vec<Arc<AtomicBool>>>,
    }

    impl MockBackend {
        fn new() -> Self {
            Self {
                next_id: AtomicU64::new(1),
                probe_ok: AtomicBool::new(true),
                connect_ok: AtomicBool::new(true),
                closed_flags: Mutex::new(Vec::new()),
            }
        }

        fn close_all_conns(&self) {
            for flag in self.closed_flags.lock().unwrap().iter() {
                flag.store(true, Ordering::SeqCst);
            }
        }
    }

    impl ConnBackend for MockBackend {
        type Conn = MockConn;

        fn connect(&self) -> Result<MockConn, StorageFailure> {
            if !self.connect_ok.load(Ordering::SeqCst) {
                return Err(UNAVAILABLE);
            }
            let id = self.next_id.fetch_add(1, Ordering::SeqCst);
            let closed = Arc::new(AtomicBool::new(false));
            self.closed_flags.lock().unwrap().push(Arc::clone(&closed));
            Ok(MockConn { id, closed })
        }

        fn probe(&self, _conn: &mut MockConn) -> Result<(), StorageFailure> {
            if self.probe_ok.load(Ordering::SeqCst) {
                Ok(())
            } else {
                Err(UNAVAILABLE)
            }
        }
    }

    #[test]
    fn pool_reuses_connections_and_caches_probe_within_ttl() {
        let pool = Arc::new(PoolCore::new(
            MockBackend::new(),
            PoolSettings {
                max_size: 4,
                checkout_timeout: Duration::from_millis(200),
                idle_timeout: Duration::from_secs(60),
                probe_cache_ttl: Duration::from_secs(5),
            },
        ));

        let id1 = {
            let mut g = pool.checkout().expect("first checkout");
            g.conn_mut().id
        };
        let id2 = {
            let mut g = pool.checkout().expect("second checkout");
            g.conn_mut().id
        };
        assert_eq!(id1, id2, "idle connection should be reused");
        let stats = pool.stats();
        assert_eq!(stats.connections_opened, 1);
        assert_eq!(stats.pool_checkouts, 2);
        assert_eq!(stats.pool_reuses, 1);
        assert_eq!(stats.probe_executions, 1);
        assert_eq!(stats.probe_cache_hits, 1);
    }

    #[test]
    fn pool_enforces_strict_capacity_and_times_out_when_exhausted() {
        let pool = Arc::new(PoolCore::new(
            MockBackend::new(),
            PoolSettings {
                max_size: 2,
                checkout_timeout: Duration::from_millis(40),
                idle_timeout: Duration::from_secs(60),
                probe_cache_ttl: Duration::from_secs(5),
            },
        ));

        let mut g1 = pool.checkout().expect("conn 1");
        let mut g2 = pool.checkout().expect("conn 2");
        assert_ne!(g1.conn_mut().id, g2.conn_mut().id);
        let third = pool.checkout();
        assert!(matches!(third, Err(StorageFailure::Timeout)));
        assert_eq!(pool.stats().connections_opened, 2);

        drop(g1);
        let g3 = pool.checkout().expect("reused after drop");
        drop(g3);
        drop(g2);
        assert_eq!(pool.stats().connections_opened, 2);
    }

    #[test]
    fn pool_evicts_idle_connections_after_idle_timeout() {
        let pool = Arc::new(PoolCore::new(
            MockBackend::new(),
            PoolSettings {
                max_size: 2,
                checkout_timeout: Duration::from_millis(200),
                idle_timeout: Duration::from_millis(25),
                probe_cache_ttl: Duration::from_secs(5),
            },
        ));

        let id1 = {
            let mut g = pool.checkout().expect("first checkout");
            g.conn_mut().id
        };
        thread::sleep(Duration::from_millis(40));
        let id2 = {
            let mut g = pool.checkout().expect("post-eviction checkout");
            g.conn_mut().id
        };
        assert_ne!(id1, id2, "expired idle connection must be evicted");
        assert_eq!(pool.stats().connections_opened, 2);
        assert_eq!(pool.stats().connections_discarded, 1);
    }

    #[test]
    fn pool_discards_broken_connection_and_invalidates_probe_cache_on_error() {
        let pool = Arc::new(PoolCore::new(
            MockBackend::new(),
            PoolSettings {
                max_size: 2,
                checkout_timeout: Duration::from_millis(200),
                idle_timeout: Duration::from_secs(60),
                probe_cache_ttl: Duration::from_secs(60),
            },
        ));

        let id1 = {
            let mut g = pool.checkout().expect("first checkout");
            let id = g.conn_mut().id;
            g.mark_broken();
            id
        };
        assert_eq!(pool.stats().connections_discarded, 1);

        // Backend enters recovery: next checkout must NOT rely on stale cached probe.
        pool.backend.probe_ok.store(false, Ordering::SeqCst);
        let res = pool.checkout();
        assert!(matches!(res, Err(UNAVAILABLE)));

        // Recovery clears: new connection opens with a fresh ID.
        pool.backend.probe_ok.store(true, Ordering::SeqCst);
        let id2 = {
            let mut g = pool.checkout().expect("recovered checkout");
            g.conn_mut().id
        };
        assert_ne!(id1, id2);
    }

    #[test]
    fn pool_discards_closed_idle_connection_and_reprobes() {
        let pool = Arc::new(PoolCore::new(
            MockBackend::new(),
            PoolSettings {
                max_size: 2,
                checkout_timeout: Duration::from_millis(200),
                idle_timeout: Duration::from_secs(60),
                probe_cache_ttl: Duration::from_secs(60),
            },
        ));

        let id1 = {
            let mut g = pool.checkout().expect("first checkout");
            g.conn_mut().id
        };
        pool.backend.close_all_conns();
        let id2 = {
            let mut g = pool.checkout().expect("checkout after socket close");
            g.conn_mut().id
        };
        assert_ne!(id1, id2);
        assert_eq!(pool.stats().connections_discarded, 1);
        assert_eq!(pool.stats().probe_executions, 2);
    }

    #[test]
    fn combined_probe_and_durable_begin_sql_preserve_durability_invariants() {
        assert!(COMBINED_PROBE_SQL.contains("synchronous_standby_names"));
        assert!(COMBINED_PROBE_SQL.contains("pg_stat_replication"));
        assert!(COMBINED_PROBE_SQL.contains("pg_is_in_recovery()"));
        let sql = durable_begin_sql(Duration::from_secs(15));
        assert_eq!(
            sql,
            "BEGIN; SET LOCAL synchronous_commit='remote_apply'; SET LOCAL statement_timeout=15000"
        );
        let ro_sql = repeatable_read_only_begin_sql(Duration::from_secs(15));
        assert_eq!(
            ro_sql,
            "BEGIN ISOLATION LEVEL REPEATABLE READ, READ ONLY; SET LOCAL statement_timeout=15000"
        );
    }
}
