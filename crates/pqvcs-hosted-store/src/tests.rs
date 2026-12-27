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
fn schema_defines_composite_audit_scope_subject_id_index() {
    assert!(SCHEMA_SQL.contains(
        "CREATE INDEX IF NOT EXISTS audit_scope_subject_id ON pqvcs_hosted_store.audit(scope_key,subject,audit_id)"
    ));
    assert!(
        !SCHEMA_SQL.contains("CONCURRENTLY"),
        "SCHEMA_SQL runs inside a transaction in install_schema and must not use CONCURRENTLY"
    );
}

#[test]
fn hosted_audit_replay_default_incremental_filters_by_cursor() {
    struct StubReplay(Vec<Vec<u8>>);
    impl HostedAuditReplay for StubReplay {
        fn read_audit_payloads(&mut self, _subject: &[u8]) -> Result<Vec<Vec<u8>>, StorageFailure> {
            Ok(self.0.clone())
        }
    }

    let mut stub = StubReplay(vec![b"ev1".to_vec(), b"ev2".to_vec(), b"ev3".to_vec()]);
    assert_eq!(
        stub.read_audit_payloads_after(b"sub", -1),
        Err(StorageFailure::BoundsExceeded)
    );
    assert_eq!(
        stub.read_audit_payloads_after(b"sub", 0),
        Ok(vec![
            (1, b"ev1".to_vec()),
            (2, b"ev2".to_vec()),
            (3, b"ev3".to_vec()),
        ])
    );
    assert_eq!(
        stub.read_audit_payloads_after(b"sub", 2),
        Ok(vec![(3, b"ev3".to_vec())])
    );
    assert_eq!(stub.read_audit_payloads_after(b"sub", 3), Ok(Vec::new()));
}

#[test]
fn outbox_is_bounded_by_aggregate_bytes() {
    let outbox = vec![
        vec![0; MAX_RECORD_BYTES / 2],
        vec![0; MAX_RECORD_BYTES / 2 + 1],
    ];
    assert_eq!(check_outbox(&outbox), Err(StorageFailure::BoundsExceeded));
}

#[cfg(feature = "postgres")]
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

#[cfg(feature = "postgres")]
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

#[cfg(feature = "postgres")]
#[test]
fn leaf_pin_verification_fails_closed_on_mismatch() {
    let expected = [0x11; 48];
    let actual = [0x22; 48];
    assert_eq!(verify_leaf_pin(None, &actual), Ok(()));
    assert_eq!(verify_leaf_pin(Some(expected), &expected), Ok(()));
    assert_eq!(verify_leaf_pin(Some(expected), &actual), Err(UNAVAILABLE));
}

#[cfg(feature = "postgres")]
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

#[cfg(feature = "postgres")]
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

#[cfg(feature = "postgres")]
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
    let valid =
        StoreConfig::new("host=127.0.0.1 port=5432 dbname=test user=pqvcs").expect("valid config");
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

#[cfg(feature = "postgres")]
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

#[cfg(feature = "postgres")]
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

#[cfg(feature = "postgres")]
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

#[cfg(feature = "postgres")]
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

#[cfg(feature = "postgres")]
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

#[cfg(feature = "postgres")]
#[test]
fn sync_dirs_empty_skips_db_and_batch_sql_uses_unnest() {
    let config = StoreConfig::with_limits(
        "host=127.0.0.1 dbname=test",
        Duration::from_secs(1),
        Duration::from_secs(1),
        64,
        64,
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

    assert_eq!(store.sync_dirs(&[]), Ok(()));
    assert_eq!(store.pool_stats().pool_checkouts, 0);

    assert!(batch::INSERT_BARRIERS_BATCH_SQL.contains("unnest($2::bytea[])"));
    assert!(batch::INSERT_BARRIERS_BATCH_SQL.contains("RETURNING barrier_id"));
    assert!(batch::VERIFY_BARRIERS_BATCH_SQL.contains("barrier_id = ANY($2::bigint[])"));
    assert!(batch::INSERT_CHUNKS_BATCH_SQL.contains("unnest($2::bytea[],$3::bytea[])"));
    assert!(batch::INSERT_OBJECTS_BATCH_SQL.contains("unnest($3::bytea[],$4::bytea[],$5::bytea[])"));

    let root = StoragePath::root();
    let d1 = StoragePath::parse(b"objects/sha384").unwrap();
    let d2 = StoragePath::parse(b"objects").unwrap();
    let dedup = batch::deduplicate_barrier_prefixes(&[&d1, &root, &d2, &d1, &root]);
    assert_eq!(
        dedup,
        vec![Vec::new(), b"objects".to_vec(), b"objects/sha384".to_vec()]
    );
}

#[cfg(feature = "postgres")]
#[test]
fn exclusive_batch_plan_and_outcome_reconciliation_handle_duplicates_and_corruption() {
    let p0 = StoragePath::parse(b"objects/0").unwrap();
    let p1 = StoragePath::parse(b"objects/1").unwrap();
    let p2 = StoragePath::parse(b"objects/2").unwrap();

    // Duplicate digest across p0/p1 and duplicate path p2 within the same batch.
    let plan = batch::plan_exclusive_batch(
        &[
            (&p0, b"same-body"),
            (&p1, b"same-body"),
            (&p2, b"first-p2"),
            (&p2, b"second-p2"),
        ],
        64,
    )
    .expect("valid plan");
    assert_eq!(plan.input_len, 4);
    assert_eq!(plan.unique_chunks.len(), 2);
    assert_eq!(plan.unique_objects.len(), 3);

    // Existing chunk length verification accepts exact matches and rejects mismatches/missing.
    let observed_chunks: Vec<(Vec<u8>, i32)> = plan
        .unique_chunks
        .iter()
        .map(|(d, b)| (d.to_vec(), i32::try_from(b.len()).unwrap()))
        .collect();
    assert_eq!(
        batch::verify_existing_chunk_lengths(&plan.unique_chunks, &observed_chunks),
        Ok(())
    );
    let mut bad_len = observed_chunks.clone();
    bad_len[0].1 += 1;
    assert_eq!(
        batch::verify_existing_chunk_lengths(&plan.unique_chunks, &bad_len),
        Err(CORRUPT)
    );
    assert_eq!(
        batch::verify_existing_chunk_lengths(&plan.unique_chunks, &observed_chunks[..1]),
        Err(CORRUPT)
    );

    // Reconcile: p0 and p2 inserted, p1 already existed in DB, second p2 was in-batch duplicate.
    let (outcomes, created) = batch::reconcile_batch_outcomes(
        plan.input_len,
        plan.unique_objects,
        &[10, 11, 12],
        vec![b"objects/2".to_vec(), b"objects/0".to_vec()],
    )
    .expect("reconcile");
    assert_eq!(
        outcomes,
        vec![
            CreateExclusiveOutcome::Created,
            CreateExclusiveOutcome::AlreadyExists,
            CreateExclusiveOutcome::Created,
            CreateExclusiveOutcome::AlreadyExists,
        ]
    );
    assert_eq!(created.len(), 2);
    assert_eq!(created[0].path_bytes, b"objects/0");
    assert_eq!(created[0].fence, FenceToken::new(10));
    assert_eq!(created[1].path_bytes, b"objects/2");
    assert_eq!(created[1].fence, FenceToken::new(12));
}
