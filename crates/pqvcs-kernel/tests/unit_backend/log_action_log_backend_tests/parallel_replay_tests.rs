use super::*;

struct FailingIterStorage {
    entries: Vec<StoredEntry>,
    fail_at: usize,
    reported_len: u64,
}

impl FailingIterStorage {
    fn new(entries: Vec<StoredEntry>, fail_at: usize) -> Self {
        let reported_len = entries.len() as u64;
        Self {
            entries,
            fail_at,
            reported_len,
        }
    }
}

impl LogStorage for FailingIterStorage {
    fn append(&mut self, stored: &StoredEntry) -> Result<(), KernelError> {
        self.entries.push(stored.clone());
        self.reported_len = self.entries.len() as u64;
        Ok(())
    }

    fn len(&self) -> u64 {
        self.reported_len
    }

    fn get(&self, index: u64) -> Result<StoredEntry, KernelError> {
        self.entries
            .get(index as usize)
            .cloned()
            .ok_or(KernelError::InvalidParams("log index out of range"))
    }

    fn iter(&self) -> Box<dyn Iterator<Item = Result<StoredEntry, KernelError>> + '_> {
        let fail_at = self.fail_at;
        Box::new(self.entries.iter().enumerate().map(move |(i, entry)| {
            if i == fail_at {
                Err(KernelError::Io(io::Error::other(format!(
                    "injected storage read error at {i}"
                ))))
            } else {
                Ok(entry.clone())
            }
        }))
    }
}

#[test]
fn parallel_replay_repo_log_matches_file_and_memory_with_delegations() {
    let w = world();
    let dir = TestDir::new("parallel-replay-repo");
    let path = dir.path().join("repo.log");
    let (mut log, _) = ActionLog::open_file(&path, config(LogKind::Repo), clock().1).unwrap();

    // Append a delegation plus > REPLAY_PARALLEL_THRESHOLD actions so parallel
    // replay is exercised in both ActionLog::open_file and ActionLog::open.
    let agent = key();
    let del_rec = delegation(&w.alice, &agent, MAX_DELEGATION_MS);
    let del_signed = signed(&del_rec, &w.alice);
    let del_env = append(&mut log, &del_signed, &w).unwrap();

    let total_actions = 140u64;
    let mut mem = MemoryLogStorage::new();
    mem.append(&log.get(0).unwrap()).unwrap();

    for i in 0..total_actions {
        let mut rec = action(w.alice.key_id(), None, &[b"src/lib.rs"]);
        rec.client_time = T0 + 1 + i;
        let s = signed(&rec, &w.alice);
        append(&mut log, &s, &w).unwrap();
        mem.append(&log.get(i + 1).unwrap()).unwrap();
    }

    let expected = snapshot(&log);
    drop(log);

    let (mut reopened_file, report) =
        ActionLog::open_file(&path, config(LogKind::Repo), clock().1).unwrap();
    assert_eq!(report.discarded_tail_bytes, 0);
    assert_eq!(snapshot(&reopened_file), expected);
    assert_eq!(reopened_file.index_of(&del_env.entry_id), Some(0));

    let mut reopened_mem = ActionLog::open(mem, config(LogKind::Repo), clock().1).unwrap();
    assert_eq!(snapshot(&reopened_mem), expected);
    assert_eq!(reopened_mem.index_of(&del_env.entry_id), Some(0));

    // Replayed delegation index works on subsequent delegated appends.
    let mut del_action = action(agent.key_id(), Some(del_env.entry_id.clone()), &[b"src/a"]);
    del_action.client_time = T0 + 500;
    let del_action_signed = signed(&del_action, &agent);
    let env_file = append(&mut reopened_file, &del_action_signed, &w).unwrap();
    let env_mem = append(&mut reopened_mem, &del_action_signed, &w).unwrap();
    assert_eq!(env_file, env_mem);
}

#[test]
fn parallel_replay_identity_log_rebuilds_exact_key_state_and_root() {
    let w = world();
    let keys = KeyStateModel::new();
    let policy = w.identity.policy().unwrap().clone();

    let dir = TestDir::new("parallel-replay-identity");
    let path = dir.path().join("identity.log");
    let mut mem = MemoryLogStorage::new();

    // Populate a fresh identity log with > REPLAY_PARALLEL_THRESHOLD entries
    // (enrollment + device addition + 80 approvals).
    let (mut file_log, _) = ActionLog::open_file(
        &path,
        config(LogKind::Identity {
            policy: policy.clone(),
        }),
        clock().1,
    )
    .unwrap();
    let enroll = signed(&enrollment(&w.alice), &w.alice);
    file_log
        .append(&enroll.payload, &enroll.signature, &keys, 0)
        .unwrap();

    let phone = key();
    let add_phone = signed(&addition(b"alice", &phone), &w.alice);
    file_log
        .append(&add_phone.payload, &add_phone.signature, &keys, 0)
        .unwrap();

    for i in 0..80u8 {
        let mut target = [0u8; 48];
        target[0] = i;
        let appr = signed(&approval(&target, ApproverRole::OrgAdmin), &w.admins[0]);
        file_log
            .append(&appr.payload, &appr.signature, &keys, 0)
            .unwrap();
    }

    for i in 0..file_log.len() {
        mem.append(&file_log.get(i).unwrap()).unwrap();
    }
    let expected_model = file_log.key_state_model().unwrap().clone();
    let expected_root = file_log.root().unwrap();
    drop(file_log);

    let (mut reopened_file, _) = ActionLog::open_file(
        &path,
        config(LogKind::Identity {
            policy: policy.clone(),
        }),
        clock().1,
    )
    .unwrap();
    assert_eq!(reopened_file.key_state_model().unwrap(), &expected_model);
    assert_eq!(reopened_file.root().unwrap(), expected_root);

    let mut reopened_mem = ActionLog::open(
        mem,
        config(LogKind::Identity {
            policy: policy.clone(),
        }),
        clock().1,
    )
    .unwrap();
    assert_eq!(reopened_mem.key_state_model().unwrap(), &expected_model);
    assert_eq!(reopened_mem.root().unwrap(), expected_root);

    // Rebuilt identity state authorizes a new addition by the added phone key.
    let tablet = key();
    let add_tablet = signed(&addition(b"alice", &tablet), &phone);
    let e_file = reopened_file
        .append(&add_tablet.payload, &add_tablet.signature, &keys, 0)
        .unwrap();
    let e_mem = reopened_mem
        .append(&add_tablet.payload, &add_tablet.signature, &keys, 0)
        .unwrap();
    assert_eq!(e_file, e_mem);
    w.identity.len();
}

#[test]
fn parallel_replay_reports_lowest_corrupt_index_across_positions_and_error_kinds() {
    let w = world();
    let (mut log, _) = repo();
    let count = 100usize;
    for i in 0..count {
        let mut rec = action(w.alice.key_id(), None, &[b"src/a"]);
        rec.client_time = T0 + i as u64;
        append(&mut log, &signed(&rec, &w.alice), &w).unwrap();
    }
    let clean: Vec<StoredEntry> = (0..count as u64).map(|i| log.get(i).unwrap()).collect();

    let open_mem = |entries: &[StoredEntry]| {
        let mut s = MemoryLogStorage::new();
        for e in entries {
            s.append(e).unwrap();
        }
        ActionLog::open(s, config(LogKind::Repo), clock().1).map(|_| ())
    };

    let open_disk = |entries: &[StoredEntry], name: &str| {
        let dir = TestDir::new(name);
        let path = dir.path().join("repo.log");
        let (mut fs, _) = FileLogStorage::open(&path).unwrap();
        fs.append_batch(entries).unwrap();
        drop(fs);
        ActionLog::open_file(&path, config(LogKind::Repo), clock().1).map(|_| ())
    };

    // Index 0 corruption.
    let mut at_zero = clean.clone();
    let last = at_zero[0].payload.len() - 1;
    at_zero[0].payload[last] ^= 1;
    assert!(matches!(
        open_mem(&at_zero),
        Err(KernelError::Corrupt { index: 0 })
    ));
    assert!(matches!(
        open_disk(&at_zero, "par-corrupt-0"),
        Err(KernelError::Corrupt { index: 0 })
    ));

    // Mid-log corruption.
    let mut at_mid = clean.clone();
    at_mid[42].signature = at_mid[41].signature.clone();
    assert!(matches!(
        open_mem(&at_mid),
        Err(KernelError::Corrupt { index: 42 })
    ));
    assert!(matches!(
        open_disk(&at_mid, "par-corrupt-mid"),
        Err(KernelError::Corrupt { index: 42 })
    ));

    // Tail corruption.
    let mut at_tail = clean.clone();
    at_tail[count - 1].envelope.push(0);
    assert!(matches!(
        open_mem(&at_tail),
        Err(KernelError::Corrupt { index }) if index == (count - 1) as u64
    ));
    assert!(matches!(
        open_disk(&at_tail, "par-corrupt-tail"),
        Err(KernelError::Corrupt { index }) if index == (count - 1) as u64
    ));

    // Multiple pre-hash corruptions: must report the lowest failing index (20).
    let mut multi = clean.clone();
    let last20 = multi[20].payload.len() - 1;
    multi[20].payload[last20] ^= 1;
    multi[75].envelope.push(0);
    assert!(matches!(
        open_mem(&multi),
        Err(KernelError::Corrupt { index: 20 })
    ));
    assert!(matches!(
        open_disk(&multi, "par-corrupt-multi"),
        Err(KernelError::Corrupt { index: 20 })
    ));

    // Sequential chain break at index 30 (tampered server_time in index 29)
    // combined with a parallel pre-hash failure at index 55: must report 30.
    let mut chain_then_prehash = clean.clone();
    let time_last_byte = b"pqvcs/envelope/v1\0".len() + 8 + 3 * (4 + 48) + 7;
    chain_then_prehash[29].envelope[time_last_byte] ^= 1;
    chain_then_prehash[55].envelope.push(0);
    assert!(matches!(
        open_mem(&chain_then_prehash),
        Err(KernelError::Corrupt { index: 30 })
    ));
    assert!(matches!(
        open_disk(&chain_then_prehash, "par-corrupt-chain"),
        Err(KernelError::Corrupt { index: 30 })
    ));
}

#[test]
fn parallel_replay_open_preserves_storage_error_and_corruption_precedence() {
    let w = world();
    let (mut log, _) = repo();
    let count = 120usize;
    for i in 0..count {
        let mut rec = action(w.alice.key_id(), None, &[b"src/a"]);
        rec.client_time = T0 + i as u64;
        append(&mut log, &signed(&rec, &w.alice), &w).unwrap();
    }
    let clean: Vec<StoredEntry> = (0..count as u64).map(|i| log.get(i).unwrap()).collect();

    // Valid entries 0..80 followed by storage error at 80 -> returns Io error.
    let failing = FailingIterStorage::new(clean.clone(), 80);
    let err = ActionLog::open(failing, config(LogKind::Repo), clock().1).unwrap_err();
    assert!(
        matches!(err, KernelError::Io(ref e) if e.to_string().contains("injected storage read error at 80")),
        "expected injected Io error at 80, got {err:?}"
    );

    // Corrupt entry at 25 followed by storage error at 80 in the same batch ->
    // returns Corrupt { index: 25 } (exact serial error precedence).
    let mut corrupt_before_io = clean;
    let last25 = corrupt_before_io[25].payload.len() - 1;
    corrupt_before_io[25].payload[last25] ^= 1;
    let failing_after_corrupt = FailingIterStorage::new(corrupt_before_io, 80);
    assert!(matches!(
        ActionLog::open(failing_after_corrupt, config(LogKind::Repo), clock().1),
        Err(KernelError::Corrupt { index: 25 })
    ));
}
