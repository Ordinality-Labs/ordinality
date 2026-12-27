use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};

use cryptoki::context::Function;
use cryptoki::error::{Error as CryptokiError, RvError};
use cryptoki::slot::Limit;

#[cfg(unix)]
use super::canonical_module_key;
use super::{
    compute_session_pool_size, get_or_init_cached, is_fatal_session_error, NativePkcs11Handle,
    Pkcs11Error, SessionOpener, SessionPool, DEFAULT_MAX_POOL_SIZE,
};

#[derive(Debug)]
struct MockSession {
    id: usize,
}

struct MockOpener {
    next_id: AtomicUsize,
    fail_next: Mutex<bool>,
}

impl MockOpener {
    fn new(start_id: usize) -> Self {
        Self {
            next_id: AtomicUsize::new(start_id),
            fail_next: Mutex::new(false),
        }
    }

    fn set_fail_next(&self, fail: bool) {
        *self.fail_next.lock().unwrap() = fail;
    }
}

impl SessionOpener<MockSession> for MockOpener {
    fn open(&self) -> Result<MockSession, Pkcs11Error> {
        let mut fail = self.fail_next.lock().unwrap();
        if *fail {
            *fail = false;
            return Err(Pkcs11Error::Session("simulated open failure".to_owned()));
        }
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        Ok(MockSession { id })
    }
}

#[test]
fn native_pkcs11_handle_is_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<NativePkcs11Handle>();
}

#[test]
fn pool_size_calculation_respects_token_limits_and_parallelism() {
    // Single-session and zero-limit tokens always cap at 1.
    assert_eq!(compute_session_pool_size(Limit::Max(0), 8), 1);
    assert_eq!(compute_session_pool_size(Limit::Max(1), 8), 1);
    assert_eq!(compute_session_pool_size(Limit::Max(1), 1), 1);

    // Multi-session tokens reserve headroom (n - 1) and cap at parallelism.
    assert_eq!(compute_session_pool_size(Limit::Max(2), 8), 1);
    assert_eq!(compute_session_pool_size(Limit::Max(4), 8), 3);
    assert_eq!(compute_session_pool_size(Limit::Max(4), 2), 2);
    assert_eq!(compute_session_pool_size(Limit::Max(4), 1), 1);
    assert_eq!(
        compute_session_pool_size(Limit::Max(128), 64),
        DEFAULT_MAX_POOL_SIZE
    );

    // Infinite and unavailable limits apply the bounded default cap.
    assert_eq!(compute_session_pool_size(Limit::Infinite, 0), 1);
    assert_eq!(compute_session_pool_size(Limit::Infinite, 4), 4);
    assert_eq!(
        compute_session_pool_size(Limit::Infinite, 64),
        DEFAULT_MAX_POOL_SIZE
    );
    assert_eq!(compute_session_pool_size(Limit::Unavailable, 0), 1);
    assert_eq!(compute_session_pool_size(Limit::Unavailable, 3), 3);
    assert_eq!(
        compute_session_pool_size(Limit::Unavailable, 64),
        DEFAULT_MAX_POOL_SIZE
    );
}

#[test]
fn session_lease_returns_session_on_normal_exit_and_panic_unwind() {
    let pool = SessionPool::new(vec![MockSession { id: 1 }], 1, MockOpener::new(2));

    // Normal exit returns session to idle pool.
    {
        let lease = pool.lease().unwrap();
        assert_eq!(lease.as_ref().unwrap().id, 1);
        assert_eq!(pool.idle_count(), 0);
    }
    assert_eq!(pool.idle_count(), 1);
    assert_eq!(pool.live_count(), 1);

    // Panic unwind also returns session to idle pool without losing it.
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let lease = pool.lease().unwrap();
        assert_eq!(lease.as_ref().unwrap().id, 1);
        panic!("simulated caller panic while holding lease");
    }));
    assert!(result.is_err());
    assert_eq!(pool.idle_count(), 1);
    assert_eq!(pool.live_count(), 1);

    // Subsequent lease reuses the returned session.
    let lease = pool.lease().unwrap();
    assert_eq!(lease.as_ref().unwrap().id, 1);
}

#[test]
fn multi_session_pool_leases_distinct_sessions_concurrently() {
    let initial = (1..=4).map(|id| MockSession { id }).collect();
    let pool = Arc::new(SessionPool::new(initial, 4, MockOpener::new(5)));
    let barrier = Arc::new(Barrier::new(4));
    let observed_ids = Arc::new(Mutex::new(Vec::new()));

    let mut handles = Vec::new();
    for _ in 0..4 {
        let pool = Arc::clone(&pool);
        let barrier = Arc::clone(&barrier);
        let observed_ids = Arc::clone(&observed_ids);
        handles.push(std::thread::spawn(move || {
            let lease = pool.lease().unwrap();
            let id = lease.as_ref().unwrap().id;
            observed_ids.lock().unwrap().push(id);
            // All 4 threads must reach this barrier simultaneously while holding
            // their leases, proving true concurrent session checkout without deadlock.
            barrier.wait();
        }));
    }

    for handle in handles {
        handle.join().unwrap();
    }

    let mut ids = observed_ids.lock().unwrap().clone();
    ids.sort_unstable();
    assert_eq!(ids, vec![1, 2, 3, 4]);
    assert_eq!(pool.idle_count(), 4);
    assert_eq!(pool.live_count(), 4);
}

#[test]
fn pool_bounds_concurrency_when_threads_exceed_pool_size() {
    let initial = (1..=3).map(|id| MockSession { id }).collect();
    let pool = Arc::new(SessionPool::new(initial, 3, MockOpener::new(4)));
    let active = Arc::new(AtomicUsize::new(0));
    let max_active = Arc::new(AtomicUsize::new(0));
    let completed = Arc::new(AtomicUsize::new(0));

    let mut handles = Vec::new();
    for _ in 0..9 {
        let pool = Arc::clone(&pool);
        let active = Arc::clone(&active);
        let max_active = Arc::clone(&max_active);
        let completed = Arc::clone(&completed);
        handles.push(std::thread::spawn(move || {
            for _ in 0..5 {
                let lease = pool.lease().unwrap();
                assert!(lease.as_ref().is_some());
                let cur = active.fetch_add(1, Ordering::SeqCst) + 1;
                max_active.fetch_max(cur, Ordering::SeqCst);
                std::thread::yield_now();
                active.fetch_sub(1, Ordering::SeqCst);
                completed.fetch_add(1, Ordering::SeqCst);
            }
        }));
    }

    for handle in handles {
        handle.join().unwrap();
    }

    assert_eq!(completed.load(Ordering::SeqCst), 45);
    assert!(max_active.load(Ordering::SeqCst) <= 3);
    assert_eq!(pool.idle_count(), 3);
}

#[test]
fn single_session_pool_serializes_concurrent_callers_without_deadlock() {
    let pool = Arc::new(SessionPool::new(
        vec![MockSession { id: 1 }],
        1,
        MockOpener::new(2),
    ));
    let active = Arc::new(AtomicUsize::new(0));
    let completed = Arc::new(AtomicUsize::new(0));

    let mut handles = Vec::new();
    for _ in 0..4 {
        let pool = Arc::clone(&pool);
        let active = Arc::clone(&active);
        let completed = Arc::clone(&completed);
        handles.push(std::thread::spawn(move || {
            for _ in 0..5 {
                let lease = pool.lease().unwrap();
                assert_eq!(lease.as_ref().unwrap().id, 1);
                let prev = active.fetch_add(1, Ordering::SeqCst);
                assert_eq!(prev, 0, "single-session pool must serialize callers");
                std::thread::yield_now();
                active.fetch_sub(1, Ordering::SeqCst);
                completed.fetch_add(1, Ordering::SeqCst);
            }
        }));
    }

    for handle in handles {
        handle.join().unwrap();
    }

    assert_eq!(completed.load(Ordering::SeqCst), 20);
    assert_eq!(pool.idle_count(), 1);
}

#[test]
fn discarded_session_is_not_returned_and_reopens_replacement() {
    let pool = SessionPool::new(vec![MockSession { id: 1 }], 1, MockOpener::new(2));

    {
        let mut lease = pool.lease().unwrap();
        assert_eq!(lease.as_ref().unwrap().id, 1);
        lease.discard();
    }
    assert_eq!(pool.idle_count(), 0);
    assert_eq!(pool.live_count(), 0);

    // Next lease reopens a fresh replacement session via the opener.
    {
        let lease = pool.lease().unwrap();
        assert_eq!(lease.as_ref().unwrap().id, 2);
        assert_eq!(pool.live_count(), 1);
    }
    assert_eq!(pool.idle_count(), 1);
    assert_eq!(pool.live_count(), 1);
}

#[test]
fn failed_reopen_releases_slot_reservation_so_later_lease_succeeds() {
    let opener = MockOpener::new(2);
    opener.set_fail_next(true);
    let pool = SessionPool::new(vec![MockSession { id: 1 }], 1, opener);

    {
        let mut lease = pool.lease().unwrap();
        lease.discard();
    }
    assert_eq!(pool.live_count(), 0);

    // First reopen fails, but reservation must roll back `live` to 0.
    assert!(pool.lease().is_err());
    assert_eq!(pool.live_count(), 0);

    // Subsequent lease succeeds with a fresh session.
    let lease = pool.lease().unwrap();
    assert_eq!(lease.as_ref().unwrap().id, 2);
}

#[test]
fn fatal_session_error_classification() {
    assert!(is_fatal_session_error(&CryptokiError::Pkcs11(
        RvError::SessionClosed,
        Function::Sign
    )));
    assert!(is_fatal_session_error(&CryptokiError::Pkcs11(
        RvError::SessionHandleInvalid,
        Function::Sign
    )));
    assert!(is_fatal_session_error(&CryptokiError::Pkcs11(
        RvError::DeviceRemoved,
        Function::Sign
    )));
    assert!(is_fatal_session_error(&CryptokiError::Pkcs11(
        RvError::TokenNotPresent,
        Function::Sign
    )));
    assert!(!is_fatal_session_error(&CryptokiError::Pkcs11(
        RvError::DataInvalid,
        Function::Sign
    )));
    assert!(!is_fatal_session_error(&CryptokiError::Pkcs11(
        RvError::BufferTooSmall,
        Function::Sign
    )));
    assert!(!is_fatal_session_error(&CryptokiError::NotSupported));
}

#[test]
fn module_cache_initializes_once_and_does_not_cache_errors() {
    let cache: Mutex<HashMap<PathBuf, Arc<usize>>> = Mutex::new(HashMap::new());
    let init_calls = AtomicUsize::new(0);
    let path = Path::new("/nonexistent/mock/libpkcs11.so");

    // Failed init is not cached.
    let err: Result<Arc<usize>, &'static str> = get_or_init_cached(&cache, path, |_| {
        init_calls.fetch_add(1, Ordering::SeqCst);
        Err("boom")
    });
    assert!(err.is_err());
    assert_eq!(init_calls.load(Ordering::SeqCst), 1);

    // First successful init populates cache; second reuses cached handle.
    let first: Arc<usize> = get_or_init_cached(&cache, path, |_| {
        let n = init_calls.fetch_add(1, Ordering::SeqCst) + 1;
        Ok::<_, &'static str>(Arc::new(n))
    })
    .unwrap();
    let second: Arc<usize> = get_or_init_cached(&cache, path, |_| {
        let n = init_calls.fetch_add(1, Ordering::SeqCst) + 1;
        Ok::<_, &'static str>(Arc::new(n))
    })
    .unwrap();

    assert!(Arc::ptr_eq(&first, &second));
    assert_eq!(init_calls.load(Ordering::SeqCst), 2);
}

#[cfg(unix)]
#[test]
fn module_cache_deduplicates_canonical_symlink_paths() {
    let tmp = std::env::temp_dir().join(format!("pqvcs-pkcs11-cache-canon-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    let real_file = tmp.join("libmock.so");
    std::fs::write(&real_file, b"mock").unwrap();
    let link_file = tmp.join("libmock-link.so");
    std::os::unix::fs::symlink(&real_file, &link_file).unwrap();

    assert_eq!(
        canonical_module_key(&real_file),
        canonical_module_key(&link_file)
    );

    let cache: Mutex<HashMap<PathBuf, Arc<usize>>> = Mutex::new(HashMap::new());
    let init_calls = AtomicUsize::new(0);
    let a = get_or_init_cached(&cache, &real_file, |_| {
        init_calls.fetch_add(1, Ordering::SeqCst);
        Ok::<_, &'static str>(Arc::new(42))
    })
    .unwrap();
    let b = get_or_init_cached(&cache, &link_file, |_| {
        init_calls.fetch_add(1, Ordering::SeqCst);
        Ok::<_, &'static str>(Arc::new(99))
    })
    .unwrap();

    assert!(Arc::ptr_eq(&a, &b));
    assert_eq!(init_calls.load(Ordering::SeqCst), 1);

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn discarded_session_wakes_blocked_waiter_to_reopen_replacement() {
    let pool = Arc::new(SessionPool::new(
        vec![MockSession { id: 1 }],
        1,
        MockOpener::new(2),
    ));
    let mut lease = pool.lease().unwrap();
    assert_eq!(lease.as_ref().unwrap().id, 1);

    let pool_waiter = Arc::clone(&pool);
    let waiter = std::thread::spawn(move || {
        let replacement = pool_waiter.lease().unwrap();
        replacement.as_ref().unwrap().id
    });

    // Give the waiter a moment to block on the condvar, then discard the leased session.
    std::thread::yield_now();
    lease.discard();
    drop(lease);

    let replacement_id = waiter.join().unwrap();
    assert_eq!(replacement_id, 2);
    assert_eq!(pool.idle_count(), 1);
    assert_eq!(pool.live_count(), 1);
}

#[test]
fn module_cache_serializes_concurrent_initializations_for_same_path() {
    let cache: Arc<Mutex<HashMap<PathBuf, Arc<usize>>>> = Arc::new(Mutex::new(HashMap::new()));
    let init_calls = Arc::new(AtomicUsize::new(0));
    let barrier = Arc::new(Barrier::new(4));

    let mut handles = Vec::new();
    for _ in 0..4 {
        let cache = Arc::clone(&cache);
        let init_calls = Arc::clone(&init_calls);
        let barrier = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            get_or_init_cached(&cache, Path::new("/mock/concurrent/libpkcs11.so"), |_| {
                let n = init_calls.fetch_add(1, Ordering::SeqCst) + 1;
                Ok::<_, &'static str>(Arc::new(n))
            })
            .unwrap()
        }));
    }

    let results: Vec<Arc<usize>> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert_eq!(init_calls.load(Ordering::SeqCst), 1);
    for r in &results {
        assert!(Arc::ptr_eq(&results[0], r));
    }
}
