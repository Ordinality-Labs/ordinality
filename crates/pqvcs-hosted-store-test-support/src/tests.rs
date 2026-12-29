use super::*;

#[test]
fn multi_subject_cas_and_journal_from() {
    let mut store = InMemoryHostedStateStore::new();
    assert!(store.load(b"sub-a").unwrap().is_none());

    let c1 = store
        .append_journal(
            b"sub-a",
            0,
            FenceToken::new(0),
            FenceToken::new(1),
            b"head-1",
            b"ev-1",
            b"aud-1",
            &[],
        )
        .unwrap();
    assert_eq!(c1.revision, 1);
    assert_eq!(c1.fence, FenceToken::new(1));

    // Wrong revision fails with GenerationMismatch.
    assert_eq!(
        store.commit(
            b"sub-a",
            0,
            FenceToken::new(1),
            FenceToken::new(2),
            b"head-2",
            b"aud-2",
            &[],
        ),
        Err(StorageFailure::GenerationMismatch {
            expected: 0,
            actual: 1
        })
    );

    // Wrong fence fails with FenceMismatch.
    assert_eq!(
        store.commit(
            b"sub-a",
            1,
            FenceToken::new(9),
            FenceToken::new(2),
            b"head-2",
            b"aud-2",
            &[],
        ),
        Err(StorageFailure::FenceMismatch {
            expected: 9,
            actual: 1
        })
    );

    // Independent subject starts at revision 0.
    let c_b = store
        .commit(
            b"sub-b",
            0,
            FenceToken::new(0),
            FenceToken::new(1),
            b"b-state",
            b"b-aud",
            &[],
        )
        .unwrap();
    assert_eq!(c_b.revision, 1);

    let c2 = store
        .append_journal(
            b"sub-a",
            1,
            FenceToken::new(1),
            FenceToken::new(2),
            b"head-2",
            b"ev-2",
            b"aud-2",
            &[],
        )
        .unwrap();
    assert_eq!(c2.revision, 2);

    let snap = store.load_journal_from(b"sub-a", 2).unwrap().unwrap();
    assert_eq!(snap.head.revision, 2);
    assert_eq!(snap.entries.len(), 1);
    assert_eq!(snap.entries[0].sequence, 2);
    assert_eq!(snap.entries[0].payload, b"ev-2");
    assert_eq!(store.load_journal_calls(), 1);
    assert_eq!(store.load_journal_from_calls(), vec![(2, 1)]);
    assert_eq!(store.append_sizes(), vec![(6, 4), (6, 4)]);
}

#[test]
fn record_bounds_and_fault_injection() {
    let mut store = InMemoryHostedStateStore::with_config(
        InMemoryStoreConfig::default()
            .with_record_bounds_validation(true)
            .with_audit_recording(true),
    );
    assert_eq!(
        store.commit(
            b"s",
            0,
            FenceToken::new(0),
            FenceToken::new(1),
            b"",
            b"aud",
            &[],
        ),
        Err(StorageFailure::BoundsExceeded)
    );
    assert_eq!(store.commit_calls(), 1);

    store.fail_next_commit_generation_mismatch();
    assert_eq!(
        store.commit(
            b"s",
            0,
            FenceToken::new(0),
            FenceToken::new(1),
            b"ok",
            b"aud",
            &[],
        ),
        Err(StorageFailure::GenerationMismatch {
            expected: 0,
            actual: 1
        })
    );
    // Next commit succeeds after one-shot failure clears.
    store
        .commit(
            b"s",
            0,
            FenceToken::new(0),
            FenceToken::new(1),
            b"ok",
            b"aud",
            &[],
        )
        .unwrap();
    assert_eq!(store.audit_payloads(b"s"), vec![b"aud".to_vec()]);
}

#[test]
fn pending_lifecycle_and_deep_clone() {
    let mut store = InMemoryHostedStateStore::new();
    assert_eq!(
        store.resolve(b"op", b"req-1").unwrap(),
        PendingResolution::Absent
    );
    store
        .reserve_pending(b"op", b"req-1", b"sub", [7; 48])
        .unwrap();
    // Idempotent re-reserve succeeds.
    store
        .reserve_pending(b"op", b"req-1", b"sub", [7; 48])
        .unwrap();
    // Mismatched digest fails with AlreadyExists.
    assert_eq!(
        store.reserve_pending(b"op", b"req-1", b"sub", [8; 48]),
        Err(StorageFailure::AlreadyExists)
    );
    assert_eq!(
        store.resolve(b"op", b"req-1").unwrap(),
        PendingResolution::Pending {
            request_digest: [7; 48]
        }
    );

    let mut forked = store.deep_clone();
    store.fail_next_complete_pending(StorageFailure::Timeout);
    assert_eq!(
        store.complete_pending(b"op", b"req-1", [7; 48], b"res", b"aud", &[]),
        Err(StorageFailure::Timeout)
    );
    store
        .complete_pending(b"op", b"req-1", [7; 48], b"res", b"aud", &[])
        .unwrap();
    assert_eq!(
        store.resolve(b"op", b"req-1").unwrap(),
        PendingResolution::Completed {
            request_digest: [7; 48],
            result: b"res".to_vec(),
        }
    );
    // Forked copy remains Pending.
    assert_eq!(
        forked.resolve(b"op", b"req-1").unwrap(),
        PendingResolution::Pending {
            request_digest: [7; 48]
        }
    );
}
