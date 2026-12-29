use super::{compress_pack, decompress_exact_io};

#[test]
fn compress_pack_runs_concurrently_across_threads_and_roundtrips() {
    let payload = b"ordinality-pack-zstd-tls-test-payload-".repeat(256);
    let expected = compress_pack(&payload).expect("single compress");

    std::thread::scope(|scope| {
        for _ in 0..8 {
            let payload = payload.as_slice();
            let expected = expected.as_slice();
            scope.spawn(move || {
                for _ in 0..8 {
                    let compressed = compress_pack(payload).expect("compress payload");
                    assert_eq!(compressed, expected);
                    assert_eq!(
                        decompress_exact_io(&compressed, payload.len()).expect("decompress"),
                        payload
                    );
                }
            });
        }
    });
}
