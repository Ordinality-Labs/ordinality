use super::*;

#[test]
fn concurrent_log_supports_delegation_identity_and_close_batch() {
    let w = world();
    let (repo_log, _) = repo();
    let concurrent = ConcurrentActionLog::new(repo_log);
    let agent = key();
    let del = signed(&delegation(&w.alice, &agent, MAX_DELEGATION_MS), &w.alice);
    let del_env = concurrent
        .append(&del.payload, &del.signature, w.keys(), w.position())
        .unwrap();

    let act = signed(
        &action(agent.key_id(), Some(del_env.entry_id.clone()), &[b"src/a"]),
        &agent,
    );
    let act_env = concurrent
        .append(&act.payload, &act.signature, w.keys(), w.position())
        .unwrap();
    assert_eq!(act_env.index, 1);

    let log_key = key();
    let cp = concurrent.close_batch(&log_key).unwrap();
    let decoded = cp.decode_record().unwrap();
    assert_eq!(decoded.tree_size, 2);
    assert_eq!(decoded.root_hash, concurrent.root().unwrap());

    // Identity log through ConcurrentActionLog.
    let id_concurrent = ConcurrentActionLog::new(w.identity);
    let phone = key();
    let add = signed(&addition(b"alice", &phone), &w.alice);
    let env = id_concurrent
        .append(&add.payload, &add.signature, &KeyStateModel::new(), 0)
        .unwrap();
    assert_eq!(env.index, 1);
    assert_eq!(id_concurrent.len().unwrap(), 2);
}

#[test]
fn concurrent_delegated_appends_coalesce_into_append_batch() {
    let w = world();
    let spy = CountingStorage::new(std::time::Duration::from_millis(5));
    let append_calls = spy.append_calls.clone();
    let batch_calls = spy.batch_calls.clone();
    let get_calls = spy.get_calls.clone();
    let max_batch_seen = spy.max_batch_seen.clone();
    let inner = ActionLog::open(spy, config(LogKind::Repo), clock().1).unwrap();
    let log = ConcurrentActionLog::new(inner);

    let agent = key();
    let del = signed(&delegation(&w.alice, &agent, MAX_DELEGATION_MS), &w.alice);
    let del_env = log
        .append(&del.payload, &del.signature, w.keys(), w.position())
        .unwrap();
    let did = del_env.entry_id;

    let threads = 12usize;
    let per_thread = 3usize;
    let total = threads * per_thread;
    let barrier = std::sync::Barrier::new(threads);

    std::thread::scope(|scope| {
        for t in 0..threads {
            let b = &barrier;
            let log = &log;
            let w = &w;
            let agent = &agent;
            let did = &did;
            scope.spawn(move || {
                let records: Vec<_> = (0..per_thread)
                    .map(|i| {
                        let mut rec =
                            action(agent.key_id(), Some(did.clone()), &[b"src/delegated"]);
                        rec.client_time = (t * 100 + i) as u64;
                        signed(&rec, agent)
                    })
                    .collect();
                b.wait();
                for s in &records {
                    log.append(&s.payload, &s.signature, w.keys(), w.position())
                        .unwrap();
                }
            });
        }
    });

    assert_eq!(log.len().unwrap(), (total + 1) as u64);
    assert_eq!(
        append_calls.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "cached delegated appends must use append_batch, not single append"
    );
    assert_eq!(
        get_calls.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "cached delegated appends must not read storage"
    );
    let batches = batch_calls.load(std::sync::atomic::Ordering::SeqCst);
    let max_batch = max_batch_seen.load(std::sync::atomic::Ordering::SeqCst);
    assert!(
        batches < total / 2,
        "expected delegated group commit coalescing, got {batches} batches for {total} entries"
    );
    assert!(
        max_batch >= 2,
        "expected multi-entry delegated batch, max seen was {max_batch}"
    );
}

#[test]
fn verifier_full_log_parity_for_concurrent_delegated_log() {
    let w = world();
    let (repo_log, _) = repo();
    let log = ConcurrentActionLog::new(repo_log);
    let agent = key();

    let del = signed(&delegation(&w.alice, &agent, MAX_DELEGATION_MS), &w.alice);
    let del_env = log
        .append(&del.payload, &del.signature, w.keys(), w.position())
        .unwrap();
    let did = del_env.entry_id;

    let threads = 6usize;
    let per_thread = 4usize;
    let barrier = std::sync::Barrier::new(threads);

    std::thread::scope(|scope| {
        for t in 0..threads {
            let b = &barrier;
            let log = &log;
            let w = &w;
            let agent = &agent;
            let did = &did;
            scope.spawn(move || {
                let records: Vec<_> = (0..per_thread)
                    .map(|i| {
                        if i % 2 == 0 {
                            let mut rec =
                                action(agent.key_id(), Some(did.clone()), &[b"src/agent"]);
                            rec.client_time = (t * 100 + i) as u64;
                            signed(&rec, agent)
                        } else {
                            let mut rec = action(w.alice.key_id(), None, &[b"src/direct"]);
                            rec.client_time = (t * 100 + i) as u64;
                            signed(&rec, &w.alice)
                        }
                    })
                    .collect();
                b.wait();
                for s in &records {
                    log.append(&s.payload, &s.signature, w.keys(), w.position())
                        .unwrap();
                }
            });
        }
    });

    let inner = log.into_inner().unwrap();
    let root = inner.root().unwrap();
    let entries: Vec<StoredEntry> = (0..inner.len()).map(|i| inner.get(i).unwrap()).collect();

    let verifier = pqvcs_kernel::verify::Verifier::new(P, ALG);
    let report = verifier.verify_full_log(entries, w.keys(), w.keys(), Some(&root));
    assert!(
        report.first_failure.is_none(),
        "unexpected failure: {:?}",
        report.first_failure
    );
    assert_eq!(report.entries_checked, inner.len());
    assert!(report.passed());
    assert!(report.flagged.is_empty());
}

#[test]
fn concurrent_append_and_close_batch_stress_linearizable() {
    let w = world();
    let spy = CountingStorage::new(std::time::Duration::from_millis(1));
    let inner = ActionLog::open(spy, config(LogKind::Repo), clock().1).unwrap();
    let log = ConcurrentActionLog::new(inner);
    let log_key = key();
    let agent = key();

    // Append a delegation first so an exclusive writer can submit
    // delegation-referencing actions concurrently with group commits.
    let del = signed(&delegation(&w.alice, &agent, MAX_DELEGATION_MS), &w.alice);
    let del_env = log
        .append(&del.payload, &del.signature, w.keys(), w.position())
        .unwrap();

    let direct_writers = 8usize;
    let per_writer = 8usize;
    let delegated_count = 6usize;
    let total = 1 + direct_writers * per_writer + delegated_count;
    let done = std::sync::atomic::AtomicBool::new(false);
    let barrier = std::sync::Barrier::new(direct_writers + 3);

    let (envelopes, checkpoints) = std::thread::scope(|scope| {
        let mut writer_handles = Vec::new();
        for t in 0..direct_writers {
            let log = &log;
            let w = &w;
            let barrier = &barrier;
            writer_handles.push(scope.spawn(move || {
                let records: Vec<_> = (0..per_writer)
                    .map(|i| {
                        let mut rec = action(w.alice.key_id(), None, &[b"src/a"]);
                        rec.client_time = (t * 100 + i + 10) as u64;
                        signed(&rec, &w.alice)
                    })
                    .collect();
                barrier.wait();
                records
                    .iter()
                    .map(|s| {
                        log.append(&s.payload, &s.signature, w.keys(), w.position())
                            .unwrap()
                    })
                    .collect::<Vec<_>>()
            }));
        }

        // Exclusive-path writer submitting delegation-referencing actions.
        let del_handle = {
            let log = &log;
            let w = &w;
            let agent = &agent;
            let del_id = del_env.entry_id.clone();
            let barrier = &barrier;
            scope.spawn(move || {
                let records: Vec<_> = (0..delegated_count)
                    .map(|i| {
                        let mut rec = action(agent.key_id(), Some(del_id.clone()), &[b"src/a"]);
                        rec.client_time = (10_000 + i) as u64;
                        signed(&rec, agent)
                    })
                    .collect();
                barrier.wait();
                records
                    .iter()
                    .map(|s| {
                        log.append(&s.payload, &s.signature, w.keys(), w.position())
                            .unwrap()
                    })
                    .collect::<Vec<_>>()
            })
        };

        // Two concurrent checkpoint closers.
        let cp_handles: Vec<_> = (0..2)
            .map(|_| {
                let log = &log;
                let log_key = &log_key;
                let done = &done;
                let barrier = &barrier;
                scope.spawn(move || {
                    barrier.wait();
                    let mut cps = Vec::new();
                    while !done.load(std::sync::atomic::Ordering::Acquire) {
                        cps.push(log.close_batch(log_key).unwrap());
                        std::thread::yield_now();
                    }
                    cps.push(log.close_batch(log_key).unwrap());
                    cps
                })
            })
            .collect();

        let mut all_envelopes = vec![del_env];
        for h in writer_handles {
            all_envelopes.extend(h.join().unwrap());
        }
        all_envelopes.extend(del_handle.join().unwrap());
        done.store(true, std::sync::atomic::Ordering::Release);

        let mut all_cps = Vec::new();
        for h in cp_handles {
            all_cps.extend(h.join().unwrap());
        }
        (all_envelopes, all_cps)
    });

    assert_eq!(envelopes.len(), total);
    let mut by_index = envelopes;
    by_index.sort_by_key(|e| e.index);
    let mut expected_prev = ALG.zero();
    for (i, env) in by_index.iter().enumerate() {
        assert_eq!(env.index, i as u64);
        assert_eq!(env.prev_entry_hash, expected_prev);
        expected_prev = ALG.digest(&env.encode().unwrap());
    }

    let inner = log.into_inner().unwrap();
    assert_eq!(inner.len(), total as u64);
    assert!(!checkpoints.is_empty());
    for cp in &checkpoints {
        cp.verify(P, log_key.public()).unwrap();
        let decoded = cp.decode_record().unwrap();
        assert!(decoded.tree_size <= total as u64);
        assert_eq!(
            decoded.root_hash,
            inner.tree().root(decoded.tree_size).unwrap()
        );
    }
}
