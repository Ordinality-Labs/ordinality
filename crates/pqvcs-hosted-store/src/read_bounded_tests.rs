use pqvcs_server_error::StorageFailure;
use pqvcs_server_foundation::storage::BoundedReadError;
#[cfg(feature = "postgres")]
use pqvcs_server_foundation::storage::{StorageFs, StoragePath};

use crate::read_bounded::{read_object_bounded_with, READ_OBJECT_BOUNDED_SQL};
use crate::CORRUPT;

type MockPgRow = Option<(i32, Option<Vec<u8>>)>;

/// Simulates PostgreSQL execution of [`READ_OBJECT_BOUNDED_SQL`] on `stored`,
/// recording the query count and total payload bytes transferred.
struct MockPgObject<'a> {
    stored: Option<&'a [u8]>,
    queries: usize,
    transferred_bytes: usize,
}

impl<'a> MockPgObject<'a> {
    fn new(stored: Option<&'a [u8]>) -> Self {
        Self {
            stored,
            queries: 0,
            transferred_bytes: 0,
        }
    }

    fn query(
        &mut self,
        pg_start: i32,
        pg_len: i32,
        reject_oversized: bool,
        start_offset_i64: i64,
        max_bytes_i64: i64,
    ) -> Result<MockPgRow, StorageFailure> {
        self.queries += 1;
        let Some(body) = self.stored else {
            return Ok(None);
        };
        let total_len = i32::try_from(body.len()).expect("test object fits i32");
        if reject_oversized && i64::from(total_len) - start_offset_i64 > max_bytes_i64 {
            return Ok(Some((total_len, None)));
        }
        let start_idx = usize::try_from(pg_start.saturating_sub(1)).unwrap_or(0);
        let len = usize::try_from(pg_len).unwrap_or(0);
        let slice = if start_idx >= body.len() || len == 0 {
            Vec::new()
        } else {
            let end = start_idx.saturating_add(len).min(body.len());
            body[start_idx..end].to_vec()
        };
        self.transferred_bytes += slice.len();
        Ok(Some((total_len, Some(slice))))
    }
}

#[test]
fn read_object_bounded_sql_uses_octet_length_and_bounded_substring_guard() {
    assert!(READ_OBJECT_BOUNDED_SQL.contains("octet_length(c.body)"));
    assert!(READ_OBJECT_BOUNDED_SQL.contains("CASE WHEN $5"));
    assert!(READ_OBJECT_BOUNDED_SQL.contains("THEN NULL"));
    assert!(READ_OBJECT_BOUNDED_SQL.contains("substring(c.body from $3 for $4)"));
}

#[test]
fn single_query_for_objects_within_max_read_bytes() {
    const MAX_READ: usize = 16 * 1024 * 1024;
    for (size, limit) in [
        (32usize, 32usize),     // 32-byte subtree digest
        (600_000, 600_000),     // 600 KB witness state
        (1_048_576, 1_048_576), // 1 MiB witness receipt
        (262_144, 262_144),     // 256 KiB publication state
        (0, 128),               // empty object
    ] {
        let payload = vec![0xA5u8; size];
        let mut mock = MockPgObject::new(Some(&payload));
        let out = read_object_bounded_with(
            MAX_READ,
            0,
            limit,
            false,
            |s, l, rej, start_i64, max_i64| mock.query(s, l, rej, start_i64, max_i64),
        )
        .expect("bounded read should succeed");
        assert_eq!(out.len(), size);
        assert_eq!(
            mock.queries, 1,
            "size={size} should execute exactly 1 SQL query"
        );
        assert_eq!(mock.transferred_bytes, size);
    }
}

#[test]
fn single_query_for_512_byte_links_and_64_kib_ledger_events() {
    const MAX_READ: usize = 16 * 1024 * 1024;
    // 512-byte link (previously up to 5 queries at 128-byte chunks) and
    // 64 KiB ledger event (previously up to 129 queries at 512-byte chunks).
    for (size, limit) in [(512usize, 512usize), (65_536, 65_536)] {
        let payload = vec![0x5Au8; size];
        let mut mock = MockPgObject::new(Some(&payload));
        let out = read_object_bounded_with(
            MAX_READ,
            0,
            limit,
            false,
            |s, l, rej, start_i64, max_i64| mock.query(s, l, rej, start_i64, max_i64),
        )
        .expect("bounded read within limit should succeed");
        assert_eq!(out, payload);
        assert_eq!(
            mock.queries, 1,
            "size={size} must execute in 1 SQL query, not chunked read_at loops"
        );
        assert_eq!(mock.transferred_bytes, size);

        // One byte over limit fails closed in 1 query with 0 payload bytes transferred.
        let oversized = vec![0x5Au8; limit + 1];
        let mut over_mock = MockPgObject::new(Some(&oversized));
        let err = read_object_bounded_with(
            MAX_READ,
            0,
            limit,
            false,
            |s, l, rej, start_i64, max_i64| over_mock.query(s, l, rej, start_i64, max_i64),
        )
        .expect_err("oversized object must fail closed");
        assert_eq!(err, BoundedReadError::SizeLimitExceeded { bytes_read: 0 });
        assert_eq!(over_mock.queries, 1);
        assert_eq!(over_mock.transferred_bytes, 0);
    }
}

#[test]
fn multi_slice_64mib_tail_uses_four_queries_at_16mib_bound() {
    const MAX_READ: usize = 16 * 1024 * 1024;
    const SIXTY_FOUR_MIB: usize = 64 * 1024 * 1024;
    // Simulate a 64 MiB object without allocating a 64 MiB source buffer by
    // returning synthetic slice bytes directly.
    let mut queries = 0usize;
    let mut slice_lens = Vec::new();
    let out = read_object_bounded_with(
        MAX_READ,
        0,
        SIXTY_FOUR_MIB,
        false,
        |pg_start, pg_len, reject_oversized, start_i64, max_i64| {
            queries += 1;
            let total_len = i32::try_from(SIXTY_FOUR_MIB).unwrap();
            if reject_oversized && i64::from(total_len) - start_i64 > max_i64 {
                return Ok(Some((total_len, None)));
            }
            let start_idx = usize::try_from(pg_start - 1).unwrap();
            let take = usize::try_from(pg_len)
                .unwrap()
                .min(SIXTY_FOUR_MIB.saturating_sub(start_idx));
            slice_lens.push(take);
            Ok(Some((total_len, Some(vec![0x5Au8; take]))))
        },
    )
    .expect("64 MiB read should succeed in 4 slices");
    assert_eq!(out.len(), SIXTY_FOUR_MIB);
    assert_eq!(queries, 4, "64 MiB at 16 MiB bound must execute 4 queries");
    assert_eq!(slice_lens, vec![MAX_READ; 4]);
}

#[test]
fn rejects_oversized_object_in_one_query_without_transferring_body() {
    let payload = vec![0xBBu8; 4096];
    let mut mock = MockPgObject::new(Some(&payload));
    let err = read_object_bounded_with(
        16 * 1024 * 1024,
        0,
        1024,
        false,
        |s, l, rej, start_i64, max_i64| mock.query(s, l, rej, start_i64, max_i64),
    )
    .expect_err("oversized object must be rejected");
    assert_eq!(err, BoundedReadError::SizeLimitExceeded { bytes_read: 0 });
    assert_eq!(mock.queries, 1);
    assert_eq!(
        mock.transferred_bytes, 0,
        "oversized rejection must transfer 0 bytes"
    );
}

#[test]
fn stop_at_limit_truncates_in_one_query_and_zero_limit_runs_zero_queries() {
    let payload: Vec<u8> = (0..100u8).collect();
    let mut mock = MockPgObject::new(Some(&payload));
    let prefix = read_object_bounded_with(
        16 * 1024 * 1024,
        10,
        25,
        true,
        |s, l, rej, start_i64, max_i64| mock.query(s, l, rej, start_i64, max_i64),
    )
    .expect("prefix probe should succeed");
    assert_eq!(prefix, &payload[10..35]);
    assert_eq!(mock.queries, 1);
    assert_eq!(mock.transferred_bytes, 25);

    let mut zero_queries = 0usize;
    let empty = read_object_bounded_with(16, 0, 0, true, |_, _, _, _, _| {
        zero_queries += 1;
        Ok(None)
    })
    .expect("zero-limit stop_at_limit should return empty");
    assert!(empty.is_empty());
    assert_eq!(zero_queries, 0);
}

#[test]
fn not_found_at_start_mid_read_out_of_range_and_corrupt_responses() {
    // Missing at start -> NotFoundAtStart in 1 query.
    let mut missing = MockPgObject::new(None);
    assert_eq!(
        read_object_bounded_with(64, 0, 64, false, |s, l, rej, st, mx| {
            missing.query(s, l, rej, st, mx)
        }),
        Err(BoundedReadError::NotFoundAtStart)
    );
    assert_eq!(missing.queries, 1);

    // Disappearing mid-read across slices -> NotFoundMidRead.
    let payload = vec![0x11u8; 40];
    let mut partial = MockPgObject::new(Some(&payload));
    let mut step = 0usize;
    assert_eq!(
        read_object_bounded_with(16, 0, 64, false, |s, l, rej, st, mx| {
            step += 1;
            if step == 1 {
                partial.query(s, l, rej, st, mx)
            } else {
                Ok(None)
            }
        }),
        Err(BoundedReadError::NotFoundMidRead)
    );

    // Out-of-range offset -> Storage(OutOfRange).
    let mut oob = MockPgObject::new(Some(&payload));
    assert_eq!(
        read_object_bounded_with(64, 100, 64, false, |s, l, rej, st, mx| {
            oob.query(s, l, rej, st, mx)
        }),
        Err(BoundedReadError::Storage(StorageFailure::OutOfRange))
    );

    // Exact EOF offset -> Ok(empty) in 1 query.
    let mut eof_mock = MockPgObject::new(Some(&payload));
    let eof = read_object_bounded_with(64, 40, 64, false, |s, l, rej, st, mx| {
        eof_mock.query(s, l, rej, st, mx)
    })
    .expect("exact EOF should return empty");
    assert!(eof.is_empty());
    assert_eq!(eof_mock.queries, 1);

    // Negative total_len -> Storage(CORRUPT).
    assert_eq!(
        read_object_bounded_with(64, 0, 64, false, |_, _, _, _, _| Ok(Some((
            -1,
            Some(vec![])
        )))),
        Err(BoundedReadError::Storage(CORRUPT))
    );

    // Zero max_read_bytes -> ZeroReadBound.
    assert_eq!(
        read_object_bounded_with(0, 0, 64, false, |_, _, _, _, _| Ok(None)),
        Err(BoundedReadError::ZeroReadBound)
    );
}

#[cfg(feature = "postgres")]
#[test]
fn pg_hosted_store_read_object_bounded_rejects_root_path_before_db() {
    use crate::{PgHostedStore, StoreConfig};
    use pqvcs_wire::hosted_enrollment::{HostedRepositoryIdentity, HostedScope};
    use std::time::Duration;

    let config = StoreConfig::with_limits(
        "host=127.0.0.1 dbname=test",
        Duration::from_secs(1),
        Duration::from_secs(1),
        64,
        16,
    )
    .expect("valid config");
    let repository =
        HostedRepositoryIdentity::new([0x11; 16], 1, b"sha-384".to_vec(), b"slh-dsa".to_vec())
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

    assert_eq!(
        store.read_object_bounded(&StoragePath::root(), 0, 16, false),
        Err(BoundedReadError::Storage(StorageFailure::InvalidPath))
    );
}
