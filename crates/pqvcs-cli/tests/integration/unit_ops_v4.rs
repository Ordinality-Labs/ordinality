//! Regression tests for v4 `.ord/opindex.cache` settled-prefix tail
//! validation, mismatched-stat byte-0 fallback, and oversized decode warnings.

use pqvcs_cli::ops::OpIndex;
use pqvcs_cli_test_support::lib_fixture::{fixture, init, snapshot};
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::history::ChangeId;

fn resign_v4_checkpoint(ckpt: &mut [u8]) {
    let payload_len = ckpt.len() - 4;
    let crc = pqvcs_kernel::crc32c(&ckpt[..payload_len]);
    ckpt[payload_len..].copy_from_slice(&crc.to_le_bytes());
}

fn v4_stat_start(alg: HashAlgorithm) -> usize {
    8 + 16 + 1 + 8 + alg.len() + 8 + alg.len()
}

#[test]
fn unsettled_racy_open_validates_only_unsettled_tail_and_mismatched_stat_verifies_from_byte_zero() {
    let mut f = fixture();
    init(&mut f);
    let change = ChangeId([58; 16]);
    let _ = snapshot(&mut f, change, b"snap-1");
    let _ = snapshot(&mut f, change, b"snap-2");
    let _ = snapshot(&mut f, change, b"snap-3");

    let alg = f.repo.config().hash;
    let ckpt_path = f.repo.dir().join("opindex.cache");
    let oplog_path = f.repo.dir().join("oplog");
    let (ro_log, _) = pqvcs_kernel::log::OpLogFile::open_read_only(&oplog_path).unwrap();
    let last_frame = *ro_log.frames().last().unwrap();
    drop(ro_log);
    let oplog_bytes = std::fs::read(&oplog_path).unwrap();
    let tail_start = usize::try_from(last_frame.offset).unwrap();
    let tail_end = tail_start
        + usize::try_from(pqvcs_kernel::log::frames::frame_size(last_frame.len)).unwrap();

    // Construct an UNSETTLED v4 checkpoint whose `settled_prefix_offset`
    // points to the start of the final frame, with a sentinel
    // `settled_prefix_digest` and `chain_digest = H(sentinel || last_frame)`.
    // If `OpIndex::open` hashed from byte 0, it would reject this digest;
    // because `OplogStatFingerprint` matches inside the racy window, it
    // must verify ONLY the final unsettled frame from `settled_prefix_digest`.
    let mut ckpt = std::fs::read(&ckpt_path).unwrap();
    assert!(ckpt.starts_with(b"ORDIDX\x00\x06"));
    let digest_start = 8 + 16 + 1 + 8;
    let digest_end = digest_start + alg.len();
    let real_digest = ckpt[digest_start..digest_end].to_vec();
    let settled_off_start = digest_end;
    let settled_dig_start = settled_off_start + 8;
    let settled_dig_end = settled_dig_start + alg.len();
    let stat_start = v4_stat_start(alg);

    let sentinel = vec![0xC3u8; alg.len()];
    let tail_chained = alg.digest_slices(&[&sentinel, &oplog_bytes[tail_start..tail_end]]);
    ckpt[digest_start..digest_end].copy_from_slice(&tail_chained);
    ckpt[settled_off_start..settled_dig_start].copy_from_slice(&last_frame.offset.to_le_bytes());
    ckpt[settled_dig_start..settled_dig_end].copy_from_slice(&sentinel);
    // Force `written_ns == mtime_ns` so `is_settled` is guaranteed false.
    let mtime_bytes: [u8; 8] = ckpt[stat_start + 24..stat_start + 32].try_into().unwrap();
    ckpt[stat_start + 40..stat_start + 48].copy_from_slice(&mtime_bytes);
    resign_v4_checkpoint(&mut ckpt);
    std::fs::write(&ckpt_path, &ckpt).unwrap();

    // Warm open inside the racy window must accept the unsettled-tail
    // verification without hashing byte 0 and without rewriting the cache.
    let (idx, _) = OpIndex::open(&f.repo).unwrap();
    assert_eq!(idx.ops().len(), 4);
    assert_eq!(
        std::fs::read(&ckpt_path).unwrap(),
        ckpt,
        "unsettled warm open must validate only the tail and avoid side-effect cache rewrites"
    );
    drop(idx);

    // Now mismatch `mtime_ns` in the checkpoint header: `OpIndex::open`
    // must NOT trust `settled_prefix_offset`, must hash from byte 0, detect
    // that `tail_chained != real_digest`, and fall back to byte-0 replay
    // rewriting the true `real_digest`.
    let mut mismatched = ckpt.clone();
    let bad_mtime = u64::from_le_bytes(mtime_bytes).saturating_sub(1);
    mismatched[stat_start + 24..stat_start + 32].copy_from_slice(&bad_mtime.to_le_bytes());
    resign_v4_checkpoint(&mut mismatched);
    std::fs::write(&ckpt_path, &mismatched).unwrap();

    let (replayed, _) = OpIndex::open(&f.repo).unwrap();
    assert_eq!(replayed.ops().len(), 4);
    let repaired = std::fs::read(&ckpt_path).unwrap();
    assert_eq!(
        &repaired[digest_start..digest_end],
        real_digest.as_slice(),
        "mismatched stat must force full byte-0 verification and rewrite real chain_digest"
    );
}

#[test]
fn oversized_v4_uncompressed_decode_limit_warns_and_falls_back_to_byte_zero() {
    let mut f = fixture();
    init(&mut f);
    let _ = snapshot(&mut f, ChangeId([59; 16]), b"snap-oversized");

    let alg = f.repo.config().hash;
    let ckpt_path = f.repo.dir().join("opindex.cache");
    let mut ckpt = std::fs::read(&ckpt_path).unwrap();
    assert!(ckpt.starts_with(b"ORDIDX\x00\x06"));

    // Overwrite `uncompressed_body_len` with 256 MiB + 1 and re-CRC so the
    // v6 decoder hits the uncompressed decode bound before allocating.
    let uncompressed_len_off = v4_stat_start(alg) + 40 + 8 + 8;
    let oversized: u64 = 256 * 1024 * 1024 + 1;
    ckpt[uncompressed_len_off..uncompressed_len_off + 8].copy_from_slice(&oversized.to_le_bytes());
    resign_v4_checkpoint(&mut ckpt);
    std::fs::write(&ckpt_path, &ckpt).unwrap();

    let stderr_buf = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let (rebuilt, _) = {
        let _guard = pqvcs_cli_core::stderr::bind(std::sync::Arc::clone(&stderr_buf));
        OpIndex::open(&f.repo).unwrap()
    };
    assert_eq!(rebuilt.ops().len(), 2);
    let warning = String::from_utf8(stderr_buf.lock().unwrap().clone()).unwrap();
    assert!(
        warning.contains("decode limit"),
        "expected oversized cache warning on stderr, got: {warning}"
    );
    let repaired = std::fs::read(&ckpt_path).unwrap();
    assert!(repaired.starts_with(b"ORDIDX\x00\x06"));
    assert_ne!(repaired, ckpt);
}
