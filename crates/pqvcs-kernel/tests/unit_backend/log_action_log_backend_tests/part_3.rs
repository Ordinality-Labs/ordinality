use super::{
    action, append, clock, config, delegation, enrollment, key, mpsc, repo, signed, snapshot,
    world, ActionLog, ActionRecord, BatchBlock, ConcurrentActionLog, CountingStorage, DecodeError,
    DelegationError, FileLogStorage, KernelError, KeyPair, KeyState, LogKind, Profile,
    ReleaseOnDrop, ServerEnvelope, SigError, Signature, SignedRecord, StoredEntry, TestDir, ALG,
    MAX_DELEGATION_MS, T0,
};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::log::LogStorage;

#[test]
fn leader_panic_during_commit_batch_wakes_all_waiters_with_poisoned() {
    let w = world();
    let mut spy = CountingStorage::new(std::time::Duration::from_millis(0));
    spy.panic_on_batch = Some(2);
    let (started_tx, started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    spy.block_batch = Some(BatchBlock {
        batch: 1,
        started: started_tx,
        release: release_rx,
    });
    let inner = ActionLog::open(spy, config(LogKind::Repo), clock().1).unwrap();
    let mut log = ConcurrentActionLog::new(inner);
    // Cap batch size at 2 so Batch 2 has 1 leader + 1 in-flight follower,
    // leaving 2 additional followers still queued in `q.pending`.
    log.max_batch_size = 2;

    let mut first_rec = action(w.alice.key_id(), None, &[b"src/0"]);
    first_rec.client_time = 1;
    let first_signed = signed(&first_rec, &w.alice);

    let queued_records: Vec<_> = (0..4)
        .map(|i| {
            let mut rec = action(w.alice.key_id(), None, &[b"src/q"]);
            rec.client_time = 10 + i;
            signed(&rec, &w.alice)
        })
        .collect();

    let (writer_outcomes, ex_outcome) = std::thread::scope(|scope| {
        let log = &log;
        let w = &w;
        let first = &first_signed;
        let release_guard = ReleaseOnDrop(release_tx.clone());

        let lead = scope
            .spawn(move || log.append(&first.payload, &first.signature, w.keys(), w.position()));
        started_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("batch 1 did not reach storage");

        let writer_handles: Vec<_> = queued_records
            .iter()
            .map(|s| {
                scope.spawn(move || {
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        log.append(&s.payload, &s.signature, w.keys(), w.position())
                    }))
                })
            })
            .collect();

        // Wait until all 4 writers are queued in `q.pending`.
        let start = std::time::Instant::now();
        loop {
            let pending = log.queue.lock().unwrap().pending.len();
            if pending == queued_records.len() {
                break;
            }
            assert!(
                start.elapsed() < std::time::Duration::from_secs(5),
                "timed out waiting for pending writers: pending={pending}"
            );
            std::thread::sleep(std::time::Duration::from_millis(1));
        }

        // Also queue an exclusive waiter so we verify it wakes with poisoned.
        let ex_handle = scope.spawn(move || log.with_exclusive_log(|| log.len()));
        loop {
            let ex_len = log.queue.lock().unwrap().exclusive_waiters.len();
            if ex_len == 1 {
                break;
            }
            assert!(
                start.elapsed() < std::time::Duration::from_secs(5),
                "timed out waiting for exclusive waiter"
            );
            std::thread::sleep(std::time::Duration::from_millis(1));
        }

        drop(release_guard);
        lead.join().unwrap().unwrap();
        let outcomes: Vec<_> = writer_handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .collect();
        let ex = ex_handle.join().unwrap();
        (outcomes, ex)
    });

    // Note: Batch 1 prefers exclusive_waiters next, so the exclusive waiter
    // runs cleanly first (returning Ok(1)), then hands off to Batch 2 which
    // panics. Wait: let's check both possibilities (exclusive ran before
    // panic or got poisoned). All non-panicking writers must get poisoned!
    let panicked = writer_outcomes.iter().filter(|r| r.is_err()).count();
    assert_eq!(panicked, 1, "exactly one batch leader must panic");
    let poisoned = writer_outcomes
        .iter()
        .filter(|r| {
            matches!(
                r,
                Ok(Err(KernelError::InvalidParams(
                    "concurrent action log lock poisoned"
                )))
            )
        })
        .count();
    assert_eq!(
        poisoned,
        queued_records.len() - 1,
        "every in-flight and queued follower must wake with lock_poisoned"
    );
    assert!(
        matches!(
            ex_outcome,
            Ok(1)
                | Err(KernelError::InvalidParams(
                    "concurrent action log lock poisoned"
                ))
        ),
        "unexpected exclusive outcome: {ex_outcome:?}"
    );

    // Subsequent appends must also immediately report lock_poisoned.
    let mut after_rec = action(w.alice.key_id(), None, &[b"src/after"]);
    after_rec.client_time = 999;
    let after_signed = signed(&after_rec, &w.alice);
    assert!(matches!(
        log.append(
            &after_signed.payload,
            &after_signed.signature,
            w.keys(),
            w.position()
        ),
        Err(KernelError::InvalidParams(
            "concurrent action log lock poisoned"
        ))
    ));
}

#[test]
fn leader_panic_during_exclusive_log_wakes_all_waiters_with_poisoned() {
    let w = world();
    let (repo_log, _) = repo();
    let log = ConcurrentActionLog::new(repo_log);
    let (entered_tx, entered_rx) = mpsc::channel();
    let (panic_tx, panic_rx) = mpsc::channel();

    let follower_recs: Vec<_> = (0..3)
        .map(|i| {
            let mut rec = action(w.alice.key_id(), None, &[b"src/f"]);
            rec.client_time = 50 + i;
            signed(&rec, &w.alice)
        })
        .collect();

    let (ex_panic, follower_results, queued_ex_result) = std::thread::scope(|scope| {
        let log = &log;
        let w = &w;

        let panicker = scope.spawn(move || {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _ = log.with_exclusive_log(|| -> Result<(), KernelError> {
                    let _ = entered_tx.send(());
                    let _ = panic_rx.recv();
                    panic!("simulated panic in with_exclusive_log");
                });
            }))
        });

        entered_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("exclusive leader did not enter");

        let f_handles: Vec<_> = follower_recs
            .iter()
            .map(|s| {
                scope.spawn(move || log.append(&s.payload, &s.signature, w.keys(), w.position()))
            })
            .collect();

        let ex2 = scope.spawn(move || log.with_exclusive_log(|| log.len()));

        let start = std::time::Instant::now();
        loop {
            let (p, e) = {
                let q = log.queue.lock().unwrap();
                (q.pending.len(), q.exclusive_waiters.len())
            };
            if p == follower_recs.len() && e == 1 {
                break;
            }
            assert!(
                start.elapsed() < std::time::Duration::from_secs(5),
                "timed out waiting for waiters: pending={p}, exclusive={e}"
            );
            std::thread::sleep(std::time::Duration::from_millis(1));
        }

        let _ = panic_tx.send(());
        let ex_panic = panicker.join().unwrap();
        let f_res: Vec<_> = f_handles.into_iter().map(|h| h.join().unwrap()).collect();
        let ex2_res = ex2.join().unwrap();
        (ex_panic, f_res, ex2_res)
    });

    assert!(ex_panic.is_err());
    for res in follower_results {
        assert!(
            matches!(
                res,
                Err(KernelError::InvalidParams(
                    "concurrent action log lock poisoned"
                ))
            ),
            "expected lock_poisoned for follower, got {res:?}"
        );
    }
    assert!(
        matches!(
            queued_ex_result,
            Err(KernelError::InvalidParams(
                "concurrent action log lock poisoned"
            ))
        ),
        "expected lock_poisoned for exclusive waiter, got {queued_ex_result:?}"
    );
}

#[test]
fn concurrent_append_preserves_error_precedence() {
    let w = world();
    let (repo_log, _) = repo();
    let log = ConcurrentActionLog::new(repo_log);

    // 1. Unknown record tag (identity record sent to repo log).
    let enroll = signed(&enrollment(&w.alice), &w.alice);
    assert!(matches!(
        log.append(&enroll.payload, &enroll.signature, w.keys(), w.position()),
        Err(KernelError::Decode(DecodeError::UnknownRecord { .. }))
    ));

    // 2. Profile mismatch (Strict action sent to Default repo log).
    let strict_key = KeyPair::generate(Profile::Strict).unwrap();
    let strict_rec = action(strict_key.key_id(), None, &[b"src/s"]);
    let strict_signed = SignedRecord::sign(&strict_rec, &strict_key, Profile::Strict).unwrap();
    assert!(matches!(
        log.append(
            &strict_signed.payload,
            &strict_signed.signature,
            w.keys(),
            w.position()
        ),
        Err(KernelError::ProfileMismatch {
            expected: Profile::Default,
            ..
        })
    ));

    // 3. Algorithm mismatch (Default payload with Strict signature alg).
    let good = signed(&action(w.alice.key_id(), None, &[b"src/a"]), &w.alice);
    let wrong_alg_sig = Signature::new(
        pqvcs_kernel::crypto::SigAlgorithm::MlDsa87,
        good.signature.bytes().to_vec(),
    );
    assert!(matches!(
        log.append(&good.payload, &wrong_alg_sig, w.keys(), w.position()),
        Err(KernelError::Signature(SigError::AlgorithmMismatch))
    ));

    // 4. Delegation exceeding MAX_DELEGATION_MS.
    let agent = key();
    let too_long = signed(
        &delegation(&w.alice, &agent, MAX_DELEGATION_MS + 1),
        &w.alice,
    );
    assert!(matches!(
        log.append(
            &too_long.payload,
            &too_long.signature,
            w.keys(),
            w.position()
        ),
        Err(KernelError::Delegation(DelegationError::TooLong))
    ));

    // 5. Unknown actor key.
    let stranger = key();
    let stranger_act = signed(&action(stranger.key_id(), None, &[b"src/x"]), &stranger);
    assert!(matches!(
        log.append(
            &stranger_act.payload,
            &stranger_act.signature,
            w.keys(),
            w.position()
        ),
        Err(KernelError::KeyState {
            state: KeyState::NotYetAdded,
            ..
        })
    ));

    assert_eq!(log.len().unwrap(), 0);
}

#[test]
fn open_file_matches_open_recovers_torn_tail_and_detects_corruption() {
    let w = world();
    let dir = TestDir::new("action-log-open-file");
    let path = dir.path().join("repo.log");

    // Populate a file-backed repo log using ActionLog::open_file.
    let (mut log, report) = ActionLog::open_file(&path, config(LogKind::Repo), clock().1).unwrap();
    assert_eq!(report.discarded_tail_bytes, 0);
    assert!(report.sidecar.is_none());
    let mut expected_envelopes = Vec::new();
    for i in 0..4u64 {
        let mut rec = action(w.alice.key_id(), None, &[b"src/a"]);
        rec.client_time = 100 + i;
        let s = signed(&rec, &w.alice);
        expected_envelopes.push(append(&mut log, &s, &w).unwrap());
    }
    let expected_snap = snapshot(&log);
    let clean_end = usize::try_from(log.storage().end).unwrap();
    let clean_bytes = std::fs::read(&path).unwrap()[..clean_end].to_vec();
    let allocated = std::fs::metadata(&path).unwrap().len();
    drop(log);

    // Parity between ActionLog::open_file and FileLogStorage::open + ActionLog::open.
    let (reopened_fast, fast_report) =
        ActionLog::open_file(&path, config(LogKind::Repo), clock().1).unwrap();
    assert_eq!(fast_report.discarded_tail_bytes, 0);
    assert_eq!(fast_report.sidecar, None);
    assert_eq!(std::fs::metadata(&path).unwrap().len(), allocated);
    assert_eq!(snapshot(&reopened_fast), expected_snap);
    for (i, env) in expected_envelopes.iter().enumerate() {
        assert_eq!(reopened_fast.index_of(&env.entry_id), Some(i as u64));
    }
    drop(reopened_fast);

    let (storage, slow_report) = FileLogStorage::open(&path).unwrap();
    let reopened_slow = ActionLog::open(storage, config(LogKind::Repo), clock().1).unwrap();
    assert_eq!(slow_report, fast_report);
    assert_eq!(snapshot(&reopened_slow), expected_snap);
    drop(reopened_slow);

    // Torn tail appended to disk is moved to a sidecar and zeroed in place.
    let torn_tail = [0xde, 0xad, 0xbe, 0xef, 0x42];
    let mut with_tail = clean_bytes.clone();
    with_tail.extend_from_slice(&torn_tail);
    std::fs::write(&path, &with_tail).unwrap();
    let (recovered, tail_report) =
        ActionLog::open_file(&path, config(LogKind::Repo), clock().1).unwrap();
    assert_eq!(tail_report.discarded_tail_bytes, torn_tail.len() as u64);
    assert_eq!(tail_report.discarded_tail_offset, clean_bytes.len() as u64);
    let sidecar = tail_report.sidecar.expect("torn tail sidecar");
    assert_eq!(std::fs::read(&sidecar).unwrap(), torn_tail);
    std::fs::remove_file(sidecar).unwrap();
    let recovered_disk = std::fs::read(&path).unwrap();
    assert_eq!(recovered_disk.len(), with_tail.len());
    assert_eq!(&recovered_disk[..clean_bytes.len()], clean_bytes.as_slice());
    assert!(recovered_disk[clean_bytes.len()..].iter().all(|&b| b == 0));
    assert_eq!(snapshot(&recovered), expected_snap);

    // Post-open corruption on disk is still detected by get and storage().iter().
    let mut damaged = clean_bytes.clone();
    damaged[12] ^= 0x01;
    std::fs::write(&path, &damaged).unwrap();
    assert!(matches!(
        recovered.get(0),
        Err(KernelError::Corrupt { index: 0 })
    ));
    let mut iter = recovered.storage().iter();
    assert!(matches!(
        iter.next(),
        Some(Err(KernelError::Corrupt { index: 0 }))
    ));
    drop(iter);
    drop(recovered);

    // Reopening with a damaged first/middle frame returns Corrupt without modifying the file.
    assert!(matches!(
        ActionLog::open_file(&path, config(LogKind::Repo), clock().1),
        Err(KernelError::Corrupt { index: 0 })
    ));
    assert_eq!(std::fs::read(&path).unwrap(), damaged);
}

#[test]
fn open_file_multi_batch_recovers_tails_and_leaves_corrupt_log_with_tail_untouched() {
    let alice = key();
    let sample_rec = action(alice.key_id(), None, &[b"src/a"]);
    let sample_signed = signed(&sample_rec, &alice);
    let sample_payload =
        pqvcs_kernel::record::Payload::<ActionRecord>::decode(&sample_signed.payload).unwrap();
    let header = sample_payload.header;
    let sig = sample_signed.signature;
    let sig_hash = ALG.digest(sig.bytes());

    let count = 1060usize;
    let mut prev_entry_hash = ALG.zero();
    let mut entries = Vec::with_capacity(count);
    for i in 0..count {
        let mut rec = action(alice.key_id(), None, &[b"src/a"]);
        rec.client_time = T0 + i as u64;
        let payload = pqvcs_kernel::record::Payload {
            header: header.clone(),
            record: rec,
        }
        .encode()
        .unwrap();
        let entry_id = ALG.digest(&payload);
        let env = ServerEnvelope {
            index: i as u64,
            prev_entry_hash,
            entry_id,
            sig_hash: sig_hash.clone(),
            server_time: T0 + i as u64,
            identity_position: 1,
            merge_record: None,
        };
        let envelope = env.encode().unwrap();
        prev_entry_hash = ALG.digest(&envelope);
        entries.push(StoredEntry {
            envelope,
            payload,
            signature: sig.clone(),
        });
    }

    let dir = TestDir::new("action-log-multi-batch-recovery");
    let path = dir.path().join("repo.log");
    let (mut fs, _) = FileLogStorage::open(&path).unwrap();
    fs.append_batch(&entries).unwrap();
    let clean_end = usize::try_from(fs.end).unwrap();
    drop(fs);
    let clean_bytes = std::fs::read(&path).unwrap()[..clean_end].to_vec();

    let (baseline_storage, _) = FileLogStorage::open(&path).unwrap();
    let baseline = ActionLog::open(baseline_storage, config(LogKind::Repo), clock().1).unwrap();
    let expected_root = baseline.root().unwrap();
    drop(baseline);

    // 1. Torn partial tail after > REPLAY_OPEN_BATCH_SIZE entries.
    let torn_tail = [0xde, 0xad, 0xbe, 0xef, 0x42];
    let mut with_torn = clean_bytes.clone();
    with_torn.extend_from_slice(&torn_tail);
    std::fs::write(&path, &with_torn).unwrap();
    let (recovered, report) =
        ActionLog::open_file(&path, config(LogKind::Repo), clock().1).unwrap();
    assert_eq!(report.discarded_tail_bytes, torn_tail.len() as u64);
    assert_eq!(report.discarded_tail_offset, clean_bytes.len() as u64);
    let sidecar = report.sidecar.expect("torn tail sidecar");
    assert_eq!(std::fs::read(&sidecar).unwrap(), torn_tail);
    std::fs::remove_file(sidecar).unwrap();
    let disk_after_torn = std::fs::read(&path).unwrap();
    assert_eq!(disk_after_torn.len(), with_torn.len());
    assert_eq!(
        &disk_after_torn[..clean_bytes.len()],
        clean_bytes.as_slice()
    );
    assert!(disk_after_torn[clean_bytes.len()..].iter().all(|&b| b == 0));
    assert_eq!(recovered.len(), count as u64);
    assert_eq!(recovered.root().unwrap(), expected_root);
    drop(recovered);

    // 2. Zero-filled tail after > REPLAY_OPEN_BATCH_SIZE entries is clean preallocated space.
    let zero_tail = [0u8; 64];
    let mut with_zeros = clean_bytes.clone();
    with_zeros.extend_from_slice(&zero_tail);
    std::fs::write(&path, &with_zeros).unwrap();
    let (recovered, report) =
        ActionLog::open_file(&path, config(LogKind::Repo), clock().1).unwrap();
    assert_eq!(report.discarded_tail_bytes, 0);
    assert_eq!(report.discarded_tail_offset, clean_bytes.len() as u64);
    assert_eq!(report.sidecar, None);
    assert_eq!(std::fs::read(&path).unwrap(), with_zeros);
    assert_eq!(recovered.len(), count as u64);
    assert_eq!(recovered.root().unwrap(), expected_root);
    drop(recovered);

    // 3. Complete final frame with a bad CRC after > REPLAY_OPEN_BATCH_SIZE entries
    //    (followed by trailing zeros inside a preallocated extent).
    let mut bad_final_frame = pqvcs_kernel::log::frames::encode_frame(b"torn-final-body")
        .unwrap()
        .0;
    let last_byte = bad_final_frame.len() - 1;
    bad_final_frame[last_byte] ^= 0xff;
    let mut with_bad_final = clean_bytes.clone();
    with_bad_final.extend_from_slice(&bad_final_frame);
    with_bad_final.extend_from_slice(&[0u8; 4096]);
    std::fs::write(&path, &with_bad_final).unwrap();
    let non_zero_len = bad_final_frame
        .iter()
        .rposition(|&b| b != 0)
        .map_or(0, |i| i + 1);
    let (recovered, report) =
        ActionLog::open_file(&path, config(LogKind::Repo), clock().1).unwrap();
    assert_eq!(report.discarded_tail_bytes, non_zero_len as u64);
    let sidecar = report.sidecar.expect("bad final crc sidecar");
    assert_eq!(
        std::fs::read(&sidecar).unwrap(),
        &bad_final_frame[..non_zero_len]
    );
    std::fs::remove_file(sidecar).unwrap();
    let disk_after_bad = std::fs::read(&path).unwrap();
    assert_eq!(disk_after_bad.len(), with_bad_final.len());
    assert_eq!(&disk_after_bad[..clean_bytes.len()], clean_bytes.as_slice());
    assert!(disk_after_bad[clean_bytes.len()..].iter().all(|&b| b == 0));
    assert_eq!(recovered.len(), count as u64);
    assert_eq!(recovered.root().unwrap(), expected_root);
    drop(recovered);

    // 4. Replay corruption (in batch 2, index 1030) combined with a torn tail must
    // fail with Corrupt { index: 1030 }, leave the file untouched, and create no sidecar.
    let mut corrupt_entries = entries;
    let last_1030 = corrupt_entries[1030].payload.len() - 1;
    corrupt_entries[1030].payload[last_1030] ^= 1;
    let corrupt_dir = TestDir::new("action-log-replay-corrupt-with-tail");
    let corrupt_path = corrupt_dir.path().join("repo.log");
    let (mut cfs, _) = FileLogStorage::open(&corrupt_path).unwrap();
    cfs.append_batch(&corrupt_entries).unwrap();
    let corrupt_end = usize::try_from(cfs.end).unwrap();
    drop(cfs);
    let mut corrupt_with_tail = std::fs::read(&corrupt_path).unwrap()[..corrupt_end].to_vec();
    corrupt_with_tail.extend_from_slice(&torn_tail);
    std::fs::write(&corrupt_path, &corrupt_with_tail).unwrap();

    assert!(matches!(
        ActionLog::open_file(&corrupt_path, config(LogKind::Repo), clock().1),
        Err(KernelError::Corrupt { index: 1030 })
    ));
    assert_eq!(std::fs::read(&corrupt_path).unwrap(), corrupt_with_tail);
    let dir_entries: Vec<_> = std::fs::read_dir(corrupt_dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(
        dir_entries.len(),
        1,
        "no sidecar should be created on replay corruption"
    );
}
