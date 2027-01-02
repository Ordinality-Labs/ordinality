use std::sync::atomic::{AtomicUsize, Ordering};

#[test]
fn stderr_color_resolver_guard_defers_caches_and_restores() {
    static CALLS: AtomicUsize = AtomicUsize::new(0);
    fn resolve_true() -> bool {
        CALLS.fetch_add(1, Ordering::Relaxed);
        true
    }

    CALLS.store(0, Ordering::Relaxed);
    {
        let _outer = super::set_stderr_color_guard(false);
        assert!(!super::stderr_color_enabled());
        {
            let _deferred = super::set_stderr_color_resolver_guard(resolve_true);
            // Guard installation must not eagerly invoke the resolver.
            assert_eq!(CALLS.load(Ordering::Relaxed), 0);
            // First query invokes the resolver once and caches its result.
            assert!(super::stderr_color_enabled());
            assert_eq!(CALLS.load(Ordering::Relaxed), 1);
            assert!(super::stderr_color_enabled());
            assert_eq!(CALLS.load(Ordering::Relaxed), 1);
        }
        // Dropping the guard restores the outer resolved setting.
        assert!(!super::stderr_color_enabled());
    }
}
