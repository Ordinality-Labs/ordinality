use super::*;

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
    let clean_bytes = std::fs::read(&path).unwrap();
    drop(log);

    // Parity between ActionLog::open_file and FileLogStorage::open + ActionLog::open.
    let (reopened_fast, fast_report) =
        ActionLog::open_file(&path, config(LogKind::Repo), clock().1).unwrap();
    assert_eq!(fast_report.discarded_tail_bytes, 0);
    assert_eq!(fast_report.sidecar, None);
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

    // Torn tail appended to disk is moved to a sidecar and truncated away.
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
    assert_eq!(std::fs::read(&path).unwrap(), clean_bytes);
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
