use super::{
    durable_begin_sql, repeatable_read_only_begin_sql, Arc, AtomicU64, ConnBackend, Duration,
    ManagedConn, Mutex, Ordering, PoolCore, PoolSettings, StorageFailure, COMBINED_PROBE_SQL,
    UNAVAILABLE,
};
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
