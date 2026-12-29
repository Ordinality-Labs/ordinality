use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use super::{decompress_exact_io, PackCompressorPool, MAX_PACK_COMPRESSORS};

#[test]
fn pack_compressor_pool_caps_concurrent_and_idle_contexts() {
    let pool = Arc::new(PackCompressorPool::new(2));
    let active = Arc::new(AtomicUsize::new(0));
    let max_seen = Arc::new(AtomicUsize::new(0));
    let payload = b"ordinality-pack-zstd-pool-test-payload-".repeat(256);

    let expected = pool.compress(&payload).expect("single compress");

    std::thread::scope(|scope| {
        for _ in 0..8 {
            let pool = Arc::clone(&pool);
            let active = Arc::clone(&active);
            let max_seen = Arc::clone(&max_seen);
            let payload = payload.as_slice();
            let expected = expected.as_slice();
            scope.spawn(move || {
                for _ in 0..8 {
                    let mut lease = pool.checkout().expect("checkout compressor");
                    let now = active.fetch_add(1, Ordering::AcqRel).saturating_add(1);
                    max_seen.fetch_max(now, Ordering::AcqRel);
                    let compressed = lease
                        .compressor
                        .as_mut()
                        .expect("leased compressor")
                        .compress(payload)
                        .expect("compress payload");
                    assert_eq!(compressed, expected);
                    assert_eq!(
                        decompress_exact_io(&compressed, payload.len()).expect("decompress"),
                        payload
                    );
                    active.fetch_sub(1, Ordering::AcqRel);
                }
            });
        }
    });

    assert!(max_seen.load(Ordering::Acquire) <= 2);
    let state = pool.state.lock().expect("pool lock");
    assert_eq!(state.in_use, 0);
    assert!(state.idle.len() <= 2);
    const { assert!(MAX_PACK_COMPRESSORS <= 4) };
}
