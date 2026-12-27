use pqvcs_kernel::crypto::{KeyPair, Profile};

use super::{close::close_dead_runs, scope::normalize_scope_pattern, *};
use crate::keys::device_signer;
use crate::ops::test_support::{fixture, init, revision, view, Fixture, TestDir};

/// An Agent signer for `run` whose Delegation, signed by the fixture's
/// device key, covers `not_before..expiry`.
fn agent_within(f: &Fixture, run: [u8; 16], not_before: u64, expiry: u64) -> Signer {
    agent_delegated_by(f, &f.device, run, not_before, expiry)
}

/// An Agent signer for `run` whose Delegation `device` signs.
fn agent_delegated_by(
    f: &Fixture,
    device: &Signer,
    run: [u8; 16],
    not_before: u64,
    expiry: u64,
) -> Signer {
    let (not_before, expiry) = if not_before == 0 && expiry == u64::MAX {
        let now = SystemClock.now();
        (now.saturating_sub(1_000), now.saturating_add(3_600_000))
    } else {
        (not_before, expiry)
    };
    let key = KeyPair::generate(Profile::Default).unwrap();
    let record = DelegationRecord {
        delegator: device.key().key_id(),
        agent_public_key: key.public().clone(),
        workload: b"local:agent".to_vec(),
        agent_run: run.to_vec(),
        scopes: vec![DelegationScope {
            repository: f.repo.config().repository.to_vec(),
            patterns: vec![b"**".to_vec()],
            actions: vec![ActionType::Land],
        }],
        not_before,
        expiry,
    };
    let delegation = SignedRecord::sign(&record, device.key(), Profile::Default).unwrap();
    let delegation_id = delegation.entry_id(f.repo.config().hash);
    Signer::Agent {
        key,
        delegation,
        delegation_id,
        run,
    }
}

#[test]
fn a_run_whose_command_never_started_ends_without_claiming_later_edits() {
    let mut f = fixture();
    init(&mut f);
    let run = [7; 16];
    let agent = agent_within(&f, run, 0, u64::MAX);
    let view = current_view(&f.repo, &f.idx).unwrap();
    let start = record(
        &f.repo,
        &mut f.idx,
        &agent,
        op_type::RUN_START,
        &view,
        &[],
        None,
    )
    .unwrap();
    // The wrapper's run directory, with `active` unlocked as it is once
    // the wrapper has returned the launch error.
    let dir = f.repo.dir().join("runs").join(hex::encode(run));
    fs::create_dir_all(&dir).unwrap();
    File::create(dir.join("active")).unwrap();

    end_unlaunched_run(&f.repo, &mut f.idx, &agent).unwrap();
    assert!(!f.idx.run_is_open(&start));
    let end = f.idx.ops().last().unwrap();
    assert_eq!(end.op_type, op_type::RUN_END);
    assert_eq!(end.run.as_deref(), Some(&run[..]));
    assert_eq!(f.idx.current_view(), end.input_view.as_ref());

    // The user edits a file; the next writing command's dead-run check
    // leaves the ended run alone instead of recording the edit as its.
    fs::write(f.repo.root().join("README.md"), b"edited later").unwrap();
    let before = f.idx.ops().len();
    let key_store = KeyStore::file(f.repo.root().join("device-keys"));
    close_dead_runs(&f.repo, &mut f.idx, &key_store, &f.device).unwrap();
    assert_eq!(f.idx.ops().len(), before, "nothing was recorded");
    assert!(f
        .idx
        .ops()
        .iter()
        .all(|op| op.op_type != op_type::RUN_CLOSED));
}

/// Records `run` as started by `agent` and leaves its `active` file
/// unlocked, as wrapper death does.
fn record_dead_run(f: &mut Fixture, agent: &Signer, run: [u8; 16]) {
    let view = current_view(&f.repo, &f.idx).unwrap();
    record(
        &f.repo,
        &mut f.idx,
        agent,
        op_type::RUN_START,
        &view,
        &[],
        None,
    )
    .unwrap();
    let dir = f.repo.dir().join("runs").join(hex::encode(run));
    fs::create_dir_all(&dir).unwrap();
    File::create(dir.join("active")).unwrap();
}

fn start_dead_run(f: &mut Fixture, run: [u8; 16]) -> Signer {
    let agent = agent_within(f, run, 0, u64::MAX);
    record_dead_run(f, &agent, run);
    agent
}

#[test]
fn agent_mode_dead_run_recovery_errors_without_creating_a_device_key() {
    let mut f = fixture();
    init(&mut f);
    let agent = start_dead_run(&mut f, [9; 16]);

    let before = f.idx.ops().len();
    let key_home = TestDir::new();
    let key_store = KeyStore::file(key_home.0.join("keys"));
    let error = close_dead_runs(&f.repo, &mut f.idx, &key_store, &agent).unwrap_err();

    assert!(matches!(error, CliError::DeadRunRecovery));
    assert!(error.to_string().contains("device-mode writing command"));
    assert!(error.to_string().contains("ord agent close"));
    assert!(error.to_string().contains("outside the agent"));
    assert_eq!(f.idx.ops().len(), before, "nothing was recorded");
    assert!(f
        .idx
        .ops()
        .iter()
        .all(|op| op.op_type != op_type::RUN_CLOSED));
    assert!(
        !key_store.dir().exists(),
        "agent-mode recovery created a device key store"
    );
}

#[test]
fn agent_mode_dead_run_recovery_uses_an_existing_device_key() {
    let mut f = fixture();
    init(&mut f);
    let key_home = TestDir::new();
    let key_store = KeyStore::file(key_home.0.join("keys"));
    let mut notice = Vec::new();
    let device = device_signer(&f.repo, &key_store, &mut notice).unwrap();
    let agent = agent_delegated_by(&f, &device, [10; 16], 0, u64::MAX);
    record_dead_run(&mut f, &agent, [10; 16]);

    let before = f.idx.ops().len();
    close_dead_runs(&f.repo, &mut f.idx, &key_store, &agent).unwrap();

    assert_eq!(f.idx.ops().len(), before.saturating_add(1));
    let closed = f.idx.ops().last().unwrap();
    assert_eq!(closed.op_type, op_type::RUN_CLOSED);
    assert!(closed.run.is_none(), "run closed is Device-signed");
}

#[test]
fn agent_mode_dead_run_recovery_errors_for_a_non_delegating_device_key() {
    let mut f = fixture();
    init(&mut f);
    let agent = start_dead_run(&mut f, [11; 16]);
    let key_home = TestDir::new();
    let key_store = KeyStore::file(key_home.0.join("keys"));
    let mut notice = Vec::new();
    device_signer(&f.repo, &key_store, &mut notice).unwrap();

    let before = f.idx.ops().len();
    let error = close_dead_runs(&f.repo, &mut f.idx, &key_store, &agent).unwrap_err();

    assert!(matches!(error, CliError::DeadRunRecovery));
    assert_eq!(f.idx.ops().len(), before, "nothing was recorded");
    assert!(f
        .idx
        .ops()
        .iter()
        .all(|op| op.op_type != op_type::RUN_CLOSED));
}

#[test]
fn spawning_a_missing_program_is_an_io_error() {
    let (_, secret) = KeyPair::generate_exportable(Profile::Default).unwrap();
    let program = OsString::from("ord-test-no-such-program-7f3a");
    let err = spawn_child(&program, &[], &[7; 16], secret, None).unwrap_err();
    assert!(
        matches!(&err, CliError::Io { source, .. } if source.kind() == io::ErrorKind::NotFound),
        "{err}"
    );
}

#[test]
fn a_run_ending_after_expiry_records_nothing_and_keeps_wc_state() {
    let mut f = fixture();
    init(&mut f);
    let agent = agent_within(&f, [8; 16], 0, 1);
    fs::write(f.repo.root().join("README.md"), b"edited by the agent").unwrap();
    let state = WcState::load(&f.repo).unwrap();
    let before = f.idx.ops().len();

    let err = end_run(&f.repo, &mut f.idx, &agent, false).unwrap_err();
    assert!(matches!(err, CliError::AgentWindow), "{err}");
    assert_eq!(f.idx.ops().len(), before, "nothing was recorded");
    assert_eq!(WcState::load(&f.repo).unwrap(), state, "WC_State unsaved");
}

#[test]
fn expired_agent_run_saves_exit_metadata_and_fails_by_default_unless_opted_in() {
    let mut f = fixture();
    init(&mut f);
    let run = [0x55; 16];
    let agent = agent_within(&f, run, 0, 1);
    let run_dir = f.repo.dir().join("runs").join(hex::encode(run));
    fs::create_dir_all(&run_dir).unwrap();

    // Case 1: Delegation already expired before `end_run` (`now >= expiry`), child exited 0.
    let mut metadata = RunMetadata {
        description: Some("expired task".to_owned()),
        command: Some(vec!["true".to_owned()]),
        exit_code: None,
    };
    let end_result = finalize_after_child_exit(&f.repo, &run, &mut metadata, &agent, 100, 100, 0);
    assert!(matches!(end_result, Err(CliError::AgentWindow)));
    assert_eq!(
        read_run_metadata(&f.repo, &run).exit_code,
        Some(0),
        "child exit code must be persisted in run metadata even on expiry"
    );

    // Default behavior returns Err(CliError::AgentWindow) even when child exited 0.
    let default_exit = resolve_child_exit_after_end(Err(CliError::AgentWindow), 0, 0, false);
    assert!(matches!(default_exit, Err(CliError::AgentWindow)));

    // Explicit `--allow-expired-exit` preserves the child exit status.
    assert_eq!(
        resolve_child_exit_after_end(Err(CliError::AgentWindow), 0, 0, true).unwrap(),
        0
    );
    assert_eq!(
        resolve_child_exit_after_end(Err(CliError::AgentWindow), 42, 42, true).unwrap(),
        42
    );

    // Case 2: Delegation expires during `end_run` (`now < expiry` check passed, but signer window expired).
    let mut metadata_during = RunMetadata {
        description: None,
        command: Some(vec!["true".to_owned()]),
        exit_code: None,
    };
    let during_result =
        finalize_after_child_exit(&f.repo, &run, &mut metadata_during, &agent, u64::MAX, 0, 0);
    assert!(matches!(during_result, Err(CliError::AgentWindow)));
    assert_eq!(read_run_metadata(&f.repo, &run).exit_code, Some(0));
}

struct CountingStore<'a> {
    inner: &'a dyn ObjectStore,
    gets: std::cell::RefCell<Vec<ObjectId>>,
}

impl<'a> CountingStore<'a> {
    fn new(inner: &'a dyn ObjectStore) -> Self {
        Self {
            inner,
            gets: std::cell::RefCell::new(Vec::new()),
        }
    }

    fn read_ids(&self) -> Vec<ObjectId> {
        self.gets.borrow().clone()
    }
}

impl ObjectStore for CountingStore<'_> {
    fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
        self.inner.put(encoded)
    }

    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
        self.gets.borrow_mut().push(id.clone());
        self.inner.get(id)
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        self.inner.contains(id)
    }
}

#[test]
fn changed_by_run_skips_untouched_sibling_directories() {
    let mut f = fixture();
    fs::create_dir_all(f.repo.root().join("touched")).unwrap();
    fs::create_dir_all(f.repo.root().join("untouched_a")).unwrap();
    fs::create_dir_all(f.repo.root().join("untouched_b/nested")).unwrap();
    fs::write(f.repo.root().join("touched/target.txt"), b"v0\n").unwrap();
    fs::write(f.repo.root().join("untouched_a/a.txt"), b"a\n").unwrap();
    fs::write(f.repo.root().join("untouched_b/nested/b.txt"), b"b\n").unwrap();
    init(&mut f);
    wc::scan::snapshot(&f.repo, &mut f.idx, &f.device).unwrap();

    let root_view =
        View::decode(&f.repo.store().get(f.idx.current_view().unwrap()).unwrap()).unwrap();
    let root_change =
        Change::decode(&f.repo.store().get(&root_view.working_copy).unwrap()).unwrap();
    let root_tree =
        pqvcs_kernel::history::Tree::decode(&f.repo.store().get(&root_change.tree).unwrap())
            .unwrap();
    let untouched_a_id = root_tree.get(b"untouched_a").unwrap().target.clone();
    let untouched_b_id = root_tree.get(b"untouched_b").unwrap().target.clone();

    let agent = agent_within(&f, [42; 16], 0, u64::MAX);
    let view = current_view(&f.repo, &f.idx).unwrap();
    let start_op_id = record(
        &f.repo,
        &mut f.idx,
        &agent,
        op_type::RUN_START,
        &view,
        &[],
        None,
    )
    .unwrap();
    for i in 1..=3 {
        fs::write(f.repo.root().join("touched/target.txt"), format!("v{i}\n")).unwrap();
        wc::scan::snapshot(&f.repo, &mut f.idx, &agent).unwrap();
    }
    end_run(&f.repo, &mut f.idx, &agent, false).unwrap();

    let start = f
        .idx
        .ops()
        .iter()
        .find(|op| op.op_id == start_op_id)
        .unwrap();
    let end = run_end(&f.idx, start);

    let counting = CountingStore::new(f.repo.store());
    let mut cache = TreeCache::new(&counting);
    let changed = changed_by_run_with_cache(&counting, &f.idx, start, end, &mut cache).unwrap();

    assert_eq!(changed, BTreeSet::from([b"touched/target.txt".to_vec()]));
    let reads = counting.read_ids();
    assert!(
        !reads.contains(&untouched_a_id),
        "untouched_a directory tree must not be read"
    );
    assert!(
        !reads.contains(&untouched_b_id),
        "untouched_b directory tree must not be read"
    );
}

fn assert_run_index_parity(repo: &Repo, idx: &OpIndex) {
    let run_index = RunListIndex::build(idx);

    let mut seen = BTreeSet::new();
    let mut legacy_starts = Vec::new();
    for op in idx
        .ops()
        .iter()
        .filter(|op| op.op_type == op_type::RUN_START)
    {
        let Some(run) = op.run.as_deref() else {
            continue;
        };
        if seen.insert(run.to_vec()) {
            legacy_starts.push(op);
        }
    }
    legacy_starts.reverse();

    let indexed_entries: Vec<&RunListEntry<'_>> = run_index.iter_newest_first().collect();
    assert_eq!(indexed_entries.len(), legacy_starts.len());

    for (entry, legacy_start) in indexed_entries.into_iter().zip(legacy_starts) {
        assert_eq!(entry.start, legacy_start);
        let indexed_end = run_index.end_of(entry);
        let legacy_end = run_end(idx, legacy_start);
        assert_eq!(indexed_end, legacy_end);

        let indexed_open = run_index.is_open(entry.start);
        let legacy_open = idx.run_is_open(&legacy_start.op_id);
        assert_eq!(indexed_open, legacy_open);

        let indexed_status =
            classify_run_status_with_open(repo, entry.start, indexed_end, indexed_open).unwrap();
        let legacy_status = classify_run_status(repo, idx, legacy_start, legacy_end).unwrap();
        assert_eq!(indexed_status, legacy_status);

        let indexed_ops = run_index.operation_count(entry.start, indexed_end);
        let indexed_undone = run_index.is_undone(entry.start);
        let legacy_undone = run_is_undone(idx, &legacy_start.op_id);
        assert_eq!(indexed_undone, legacy_undone);
        let indexed_summary = summarize_run_with_precomputed(
            repo,
            idx,
            entry.start,
            indexed_end,
            indexed_open,
            indexed_ops,
            indexed_undone,
        )
        .unwrap();
        let legacy_summary = summarize_run(repo, idx, legacy_start, legacy_end).unwrap();
        assert_eq!(indexed_summary, legacy_summary);
    }
}

fn append_raw_op(
    repo: &Repo,
    signer: &Signer,
    operation_type: u64,
    agent_run: Option<[u8; 16]>,
    inputs: Vec<ObjectId>,
    outputs: Vec<ObjectId>,
) -> ObjectId {
    use pqvcs_kernel::log::OpLogFile;
    use pqvcs_kernel::record::{op_id, StoredRecord};

    let config = repo.config();
    let key = signer.key();
    let delegation = match signer {
        Signer::Device(_) => None,
        Signer::Agent { delegation_id, .. } => Some(delegation_id.clone()),
    };
    let op = LocalOperationRecord {
        operation_type,
        repository: config.repository.to_vec(),
        signer: key.key_id(),
        delegation,
        agent_run: agent_run.map(|r| r.to_vec()),
        previous: config.hash.zero(),
        inputs,
        outputs,
        client_time: SystemClock.now(),
    };
    let signed = SignedRecord::sign(&op, key, config.profile).unwrap();
    let id = op_id(&signed, config.hash);
    let (mut log, _) = OpLogFile::open(repo.dir().join("oplog")).unwrap();
    log.append(&StoredRecord::from_signed(&signed)).unwrap();
    id
}

#[test]
fn run_list_index_matches_legacy_helpers_across_statuses_and_interleaved_ops() {
    let mut f = fixture();
    let wc = init(&mut f);
    let v0 = current_view(&f.repo, &f.idx).unwrap();

    let ended_run = [0x01; 16];
    let closed_run = [0x02; 16];
    let dead_run = [0x03; 16];
    let active_run = [0x04; 16];

    let a_ended = agent_within(&f, ended_run, 0, u64::MAX);
    let a_closed = agent_within(&f, closed_run, 0, u64::MAX);
    let a_dead = agent_within(&f, dead_run, 0, u64::MAX);
    let a_active = agent_within(&f, active_run, 0, u64::MAX);

    // Start ended_run and interleaved closed_run.
    record(
        &f.repo,
        &mut f.idx,
        &a_ended,
        op_type::RUN_START,
        &v0,
        &[],
        None,
    )
    .unwrap();
    let closed_start = record(
        &f.repo,
        &mut f.idx,
        &a_closed,
        op_type::RUN_START,
        &v0,
        &[],
        None,
    )
    .unwrap();

    // Interleaved snapshots from a_ended, device, and a_closed.
    let r1 = revision(&f.repo, ChangeId([1; 16]), Some(&wc), b"ended edit");
    let v1 = view(&r1, None);
    record(
        &f.repo,
        &mut f.idx,
        &a_ended,
        op_type::SNAPSHOT,
        &v1,
        std::slice::from_ref(&r1),
        None,
    )
    .unwrap();

    let r2 = revision(&f.repo, ChangeId([2; 16]), Some(&r1), b"device edit");
    let v2 = view(&r2, None);
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::SNAPSHOT,
        &v2,
        std::slice::from_ref(&r2),
        None,
    )
    .unwrap();

    let r3 = revision(&f.repo, ChangeId([3; 16]), Some(&r2), b"closed edit");
    let v3 = view(&r3, None);
    record(
        &f.repo,
        &mut f.idx,
        &a_closed,
        op_type::SNAPSHOT,
        &v3,
        std::slice::from_ref(&r3),
        None,
    )
    .unwrap();

    // End ended_run normally and close closed_run via device RUN_CLOSED.
    record(
        &f.repo,
        &mut f.idx,
        &a_ended,
        op_type::RUN_END,
        &v3,
        &[],
        None,
    )
    .unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::RUN_CLOSED,
        &v3,
        &[],
        Some(&closed_start),
    )
    .unwrap();

    // Dead run: open with a post-start snapshot (tests fallback to last op for run)
    // and an unlocked active file.
    record_dead_run(&mut f, &a_dead, dead_run);
    let r4 = revision(&f.repo, ChangeId([4; 16]), Some(&r3), b"dead edit");
    let v4 = view(&r4, None);
    record(
        &f.repo,
        &mut f.idx,
        &a_dead,
        op_type::SNAPSHOT,
        &v4,
        std::slice::from_ref(&r4),
        None,
    )
    .unwrap();

    // Active run: open with a held exclusive lock on active file.
    record(
        &f.repo,
        &mut f.idx,
        &a_active,
        op_type::RUN_START,
        &v4,
        &[],
        None,
    )
    .unwrap();
    let active_dir = f.repo.dir().join("runs").join(hex::encode(active_run));
    fs::create_dir_all(&active_dir).unwrap();
    let active_file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(active_dir.join("active"))
        .unwrap();
    active_file.try_lock().unwrap();

    assert_run_index_parity(&f.repo, &f.idx);
    let run_index = RunListIndex::build(&f.idx);
    let entries: Vec<&RunListEntry<'_>> = run_index.iter_newest_first().collect();
    let statuses: Vec<RunStatus> = entries
        .iter()
        .map(|entry| {
            let end = run_index.end_of(entry);
            classify_run_status_with_open(&f.repo, entry.start, end, run_index.is_open(entry.start))
                .unwrap()
        })
        .collect();
    assert_eq!(
        statuses,
        vec![
            RunStatus::Active,
            RunStatus::Dead,
            RunStatus::Closed,
            RunStatus::Ended,
        ]
    );
    // Verify operation counts: active=1, dead=2, closed=3 (start + snapshot + RUN_CLOSED), ended=3.
    let counts: Vec<u64> = entries
        .iter()
        .map(|entry| run_index.operation_count(entry.start, run_index.end_of(entry)))
        .collect();
    assert_eq!(counts, vec![1, 2, 3, 3]);
}

#[test]
fn run_list_index_matches_legacy_helpers_on_malformed_logs() {
    let mut f = fixture();
    init(&mut f);
    let view_id = f.idx.current_view().unwrap().clone();

    let dup_run = [0x11; 16];
    let ooo_end_run = [0x12; 16];
    let same_signer_closed_run = [0x13; 16];
    let double_close_run = [0x14; 16];

    let a_dup = agent_within(&f, dup_run, 0, u64::MAX);
    let a_ooo = agent_within(&f, ooo_end_run, 0, u64::MAX);
    let a_same = agent_within(&f, same_signer_closed_run, 0, u64::MAX);
    let a_double = agent_within(&f, double_close_run, 0, u64::MAX);

    // 1. Out-of-order RUN_END before RUN_START for ooo_end_run.
    append_raw_op(
        &f.repo,
        &a_ooo,
        op_type::RUN_END,
        Some(ooo_end_run),
        vec![view_id.clone()],
        vec![view_id.clone()],
    );
    append_raw_op(
        &f.repo,
        &a_ooo,
        op_type::RUN_START,
        Some(ooo_end_run),
        vec![view_id.clone()],
        vec![view_id.clone()],
    );

    // 2. Duplicate RUN_START records for dup_run, then RUN_END.
    append_raw_op(
        &f.repo,
        &a_dup,
        op_type::RUN_START,
        Some(dup_run),
        vec![view_id.clone()],
        vec![view_id.clone()],
    );
    append_raw_op(
        &f.repo,
        &a_dup,
        op_type::RUN_START,
        Some(dup_run),
        vec![view_id.clone()],
        vec![view_id.clone()],
    );
    append_raw_op(
        &f.repo,
        &a_dup,
        op_type::RUN_END,
        Some(dup_run),
        vec![view_id.clone()],
        vec![view_id.clone()],
    );

    // 3. Malformed RUN_CLOSED signed by start.signer (must not double-count).
    let same_start = append_raw_op(
        &f.repo,
        &a_same,
        op_type::RUN_START,
        Some(same_signer_closed_run),
        vec![view_id.clone()],
        vec![view_id.clone()],
    );
    append_raw_op(
        &f.repo,
        &a_same,
        op_type::RUN_CLOSED,
        Some(same_signer_closed_run),
        vec![view_id.clone(), same_start],
        vec![view_id.clone()],
    );

    // 4. Both RUN_END and a later RUN_CLOSED targeting the same start.
    let double_start = append_raw_op(
        &f.repo,
        &a_double,
        op_type::RUN_START,
        Some(double_close_run),
        vec![view_id.clone()],
        vec![view_id.clone()],
    );
    append_raw_op(
        &f.repo,
        &a_double,
        op_type::RUN_END,
        Some(double_close_run),
        vec![view_id.clone()],
        vec![view_id.clone()],
    );
    append_raw_op(
        &f.repo,
        &f.device,
        op_type::RUN_CLOSED,
        None,
        vec![view_id.clone(), double_start],
        vec![view_id],
    );

    let (replayed, _) = OpIndex::open_read_only(&f.repo).unwrap();
    assert_run_index_parity(&f.repo, &replayed);

    // Specifically verify same_signer_closed_run has count 2 (not 3 from double-counting).
    let run_index = RunListIndex::build(&replayed);
    let same_entry = run_index
        .entries
        .iter()
        .find(|e| e.start.run.as_deref() == Some(&same_signer_closed_run[..]))
        .unwrap();
    let same_end = run_index.end_of(same_entry);
    assert_eq!(run_index.operation_count(same_entry.start, same_end), 2);
}

#[test]
fn format_duration_handles_open_seconds_minutes_and_hours() {
    assert_eq!(format_duration(None), "-");
    assert_eq!(format_duration(Some(0)), "0s");
    assert_eq!(format_duration(Some(12)), "12s");
    assert_eq!(format_duration(Some(59)), "59s");
    assert_eq!(format_duration(Some(60)), "1m 00s");
    assert_eq!(format_duration(Some(225)), "3m 45s");
    assert_eq!(format_duration(Some(3_599)), "59m 59s");
    assert_eq!(format_duration(Some(3_600)), "1h 00m");
    assert_eq!(format_duration(Some(3_720)), "1h 02m");
    assert_eq!(format_duration(Some(90_000)), "25h 00m");
}

#[test]
fn run_list_index_tracks_undo_run_and_clears_when_undo_run_is_undone() {
    let mut f = fixture();
    let wc = init(&mut f);
    let v0 = current_view(&f.repo, &f.idx).unwrap();
    let run = [0x61; 16];
    let agent = agent_within(&f, run, 0, u64::MAX);

    let start_id = record(
        &f.repo,
        &mut f.idx,
        &agent,
        op_type::RUN_START,
        &v0,
        &[],
        None,
    )
    .unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &agent,
        op_type::RUN_END,
        &v0,
        &[],
        None,
    )
    .unwrap();

    assert_run_index_parity(&f.repo, &f.idx);
    assert!(!run_is_undone(&f.idx, &start_id));

    // Record UNDO_RUN targeting start_id.
    let undo_run_id = record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::UNDO_RUN,
        &v0,
        std::slice::from_ref(&wc),
        Some(&start_id),
    )
    .unwrap();
    assert_run_index_parity(&f.repo, &f.idx);
    assert!(run_is_undone(&f.idx, &start_id));

    // Plain UNDO targeting the UNDO_RUN marks the UNDO_RUN undone, so the run is no longer undone.
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::UNDO,
        &v0,
        &[],
        Some(&undo_run_id),
    )
    .unwrap();
    assert_run_index_parity(&f.repo, &f.idx);
    assert!(!run_is_undone(&f.idx, &start_id));
}

#[test]
fn changed_summary_by_run_aggregates_multi_step_binary_symlink_and_oversized() {
    use pqvcs_kernel::chunk::{store_file, ChunkerParams};
    use pqvcs_kernel::history::{Tree, TreeEntry};

    let mut f = fixture();
    let wc = init(&mut f);
    let params = ChunkerParams::default();
    let hash = f.repo.config().hash;

    let make_blob = |bytes: &[u8]| store_file(f.repo.store(), hash, bytes, &params).unwrap();
    let store_tree = |entries: Vec<TreeEntry>| {
        let tree = Tree::new(entries).unwrap();
        f.repo.store().put(&tree.encode().unwrap()).unwrap()
    };
    let make_view = |tree_id: ObjectId, parent: &ObjectId, desc: &[u8]| {
        let change = Change {
            id: ChangeId::random().unwrap(),
            parents: vec![parent.clone()],
            predecessors: vec![],
            tree: tree_id,
            description: desc.to_vec(),
            time: SystemClock.now(),
        };
        let rev = f.repo.store().put(&change.encode().unwrap()).unwrap();
        (View::new(rev.clone(), vec![]).unwrap(), rev)
    };

    // Initial tree with mod.txt, del.txt, revert.txt.
    let base_mod = make_blob(b"line1\nline2\n");
    let base_del = make_blob(b"old1\nold2\nold3\n");
    let base_rev = make_blob(b"same\n");
    let t0 = store_tree(vec![
        TreeEntry {
            name: b"del.txt".to_vec(),
            kind: EntryKind::File,
            target: base_del.clone(),
        },
        TreeEntry {
            name: b"mod.txt".to_vec(),
            kind: EntryKind::File,
            target: base_mod.clone(),
        },
        TreeEntry {
            name: b"revert.txt".to_vec(),
            kind: EntryKind::File,
            target: base_rev.clone(),
        },
    ]);
    let (v0, r0) = make_view(t0, &wc, b"base");
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::SNAPSHOT,
        &v0,
        std::slice::from_ref(&r0),
        None,
    )
    .unwrap();

    let run = [0x62; 16];
    let agent = agent_within(&f, run, 0, u64::MAX);
    record(
        &f.repo,
        &mut f.idx,
        &agent,
        op_type::RUN_START,
        &v0,
        &[],
        None,
    )
    .unwrap();

    // Step 1: add add.txt, ephemeral.txt, bin.dat, invalid_utf8.dat, link.sym, big.txt; modify mod.txt & revert.txt; delete del.txt.
    let add1 = make_blob(b"a1\n");
    let eph = make_blob(b"temp\n");
    let bin = make_blob(b"\x89PNG\x00\x01");
    let invalid_utf8 = make_blob(b"hello \xff\xfe world\n");
    let sym = make_blob(b"target");
    let big = make_blob(&vec![b'a'; (MAX_DIFFSTAT_BYTES as usize) + 64]);
    let mod1 = make_blob(b"line1\nchanged\n");
    let rev1 = make_blob(b"different\n");
    let t1 = store_tree(vec![
        TreeEntry {
            name: b"add.txt".to_vec(),
            kind: EntryKind::File,
            target: add1,
        },
        TreeEntry {
            name: b"big.txt".to_vec(),
            kind: EntryKind::File,
            target: big.clone(),
        },
        TreeEntry {
            name: b"bin.dat".to_vec(),
            kind: EntryKind::File,
            target: bin.clone(),
        },
        TreeEntry {
            name: b"ephemeral.txt".to_vec(),
            kind: EntryKind::File,
            target: eph,
        },
        TreeEntry {
            name: b"invalid_utf8.dat".to_vec(),
            kind: EntryKind::File,
            target: invalid_utf8.clone(),
        },
        TreeEntry {
            name: b"link.sym".to_vec(),
            kind: EntryKind::Symlink,
            target: sym.clone(),
        },
        TreeEntry {
            name: b"mod.txt".to_vec(),
            kind: EntryKind::File,
            target: mod1,
        },
        TreeEntry {
            name: b"revert.txt".to_vec(),
            kind: EntryKind::File,
            target: rev1,
        },
    ]);
    let (v1, r1) = make_view(t1, &r0, b"step one");
    record(
        &f.repo,
        &mut f.idx,
        &agent,
        op_type::SNAPSHOT,
        &v1,
        std::slice::from_ref(&r1),
        None,
    )
    .unwrap();

    // Step 2: update add.txt (2 lines), update mod.txt (add line3, keep line1, drop line2),
    // delete ephemeral.txt, revert revert.txt back to base_rev.
    let add2 = make_blob(b"a1\na2\n");
    let mod2 = make_blob(b"line1\nline2_new\nline3\n");
    let t2 = store_tree(vec![
        TreeEntry {
            name: b"add.txt".to_vec(),
            kind: EntryKind::File,
            target: add2,
        },
        TreeEntry {
            name: b"big.txt".to_vec(),
            kind: EntryKind::File,
            target: big,
        },
        TreeEntry {
            name: b"bin.dat".to_vec(),
            kind: EntryKind::File,
            target: bin,
        },
        TreeEntry {
            name: b"invalid_utf8.dat".to_vec(),
            kind: EntryKind::File,
            target: invalid_utf8,
        },
        TreeEntry {
            name: b"link.sym".to_vec(),
            kind: EntryKind::Symlink,
            target: sym,
        },
        TreeEntry {
            name: b"mod.txt".to_vec(),
            kind: EntryKind::File,
            target: mod2,
        },
        TreeEntry {
            name: b"revert.txt".to_vec(),
            kind: EntryKind::File,
            target: base_rev,
        },
    ]);
    let (v2, r2) = make_view(t2, &r1, b"step two");
    record(
        &f.repo,
        &mut f.idx,
        &agent,
        op_type::SNAPSHOT,
        &v2,
        std::slice::from_ref(&r2),
        None,
    )
    .unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &agent,
        op_type::RUN_END,
        &v2,
        &[],
        None,
    )
    .unwrap();

    let start = resolve_run(&f.idx, &hex::encode(run)).unwrap();
    let end = run_end(&f.idx, start);
    let summary = changed_summary_by_run(&f.repo, &f.idx, start, end).unwrap();
    let legacy_paths = changed_by_run(&f.repo, &f.idx, start, end).unwrap();
    let summary_paths: BTreeSet<Vec<u8>> = summary.iter().map(|s| s.path.clone()).collect();
    assert_eq!(summary_paths, legacy_paths);

    let by_path: HashMap<&[u8], &FileChangeSummary> =
        summary.iter().map(|s| (s.path.as_slice(), s)).collect();
    assert_eq!(
        by_path[b"add.txt".as_slice()],
        &FileChangeSummary {
            path: b"add.txt".to_vec(),
            action: FileAction::Added,
            stat: DiffStat::Lines {
                added: 2,
                removed: 0
            },
        }
    );
    assert_eq!(
        by_path[b"mod.txt".as_slice()],
        &FileChangeSummary {
            path: b"mod.txt".to_vec(),
            action: FileAction::Modified,
            stat: DiffStat::Lines {
                added: 2,
                removed: 1
            },
        }
    );
    assert_eq!(
        by_path[b"del.txt".as_slice()],
        &FileChangeSummary {
            path: b"del.txt".to_vec(),
            action: FileAction::Deleted,
            stat: DiffStat::Lines {
                added: 0,
                removed: 3
            },
        }
    );
    assert_eq!(by_path[b"bin.dat".as_slice()].stat, DiffStat::Binary);
    assert_eq!(
        by_path[b"invalid_utf8.dat".as_slice()].stat,
        DiffStat::Binary
    );
    assert_eq!(by_path[b"link.sym".as_slice()].stat, DiffStat::Unavailable);
    assert_eq!(by_path[b"big.txt".as_slice()].stat, DiffStat::Unavailable);
    assert_eq!(
        by_path[b"revert.txt".as_slice()],
        &FileChangeSummary {
            path: b"revert.txt".to_vec(),
            action: FileAction::Modified,
            stat: DiffStat::Lines {
                added: 0,
                removed: 0
            },
        }
    );
    assert_eq!(
        by_path[b"ephemeral.txt".as_slice()],
        &FileChangeSummary {
            path: b"ephemeral.txt".to_vec(),
            action: FileAction::Deleted,
            stat: DiffStat::Lines {
                added: 0,
                removed: 0
            },
        }
    );

    let timeline = run_timeline(&f.repo, &f.idx, start, end).unwrap();
    assert_eq!(timeline.len(), 4);
    assert_eq!(timeline[0].op_type, op_type::RUN_START);
    assert_eq!(timeline[1].op_type, op_type::SNAPSHOT);
    assert_eq!(
        timeline[1].description.as_deref(),
        Some(b"step one".as_slice())
    );
    assert_eq!(timeline[2].op_type, op_type::SNAPSHOT);
    assert_eq!(
        timeline[2].description.as_deref(),
        Some(b"step two".as_slice())
    );
    assert_eq!(timeline[3].op_type, op_type::RUN_END);
}

#[test]
fn filter_changed_paths_handles_files_dirs_excludes_and_case_sensitivity() {
    let changed: BTreeSet<Vec<u8>> = [
        b"src/app.rs".to_vec(),
        b"src/lib.rs".to_vec(),
        b"Docs/Guide.md".to_vec(),
        b"config.toml".to_vec(),
    ]
    .into_iter()
    .collect();

    // Directory prefix + exclude.
    let filtered = filter_changed_paths(
        &changed,
        &[b"src".to_vec()],
        &[b"src/lib.rs".to_vec()],
        false,
        "abcd",
    )
    .unwrap();
    assert_eq!(filtered, BTreeSet::from([b"src/app.rs".to_vec()]));

    // Empty include (`.`) matches all, minus exclude.
    let filtered =
        filter_changed_paths(&changed, &[Vec::new()], &[b"src".to_vec()], false, "abcd").unwrap();
    assert_eq!(
        filtered,
        BTreeSet::from([b"Docs/Guide.md".to_vec(), b"config.toml".to_vec()])
    );

    // Requested path not changed by run errors clearly.
    let err =
        filter_changed_paths(&changed, &[b"missing.rs".to_vec()], &[], false, "abcd").unwrap_err();
    assert!(matches!(
        err,
        CliError::PathNotChangedByRun { ref path, ref run }
            if path == b"missing.rs" && run == "abcd"
    ));

    // Case-sensitive rejects wrong case; case-insensitive resolves unambiguously.
    assert!(
        filter_changed_paths(&changed, &[b"docs/guide.md".to_vec()], &[], false, "abcd",).is_err()
    );
    let ci =
        filter_changed_paths(&changed, &[b"docs/guide.md".to_vec()], &[], true, "abcd").unwrap();
    assert_eq!(ci, BTreeSet::from([b"Docs/Guide.md".to_vec()]));

    // Case-insensitive rejects ambiguous spellings.
    let ambiguous_changed: BTreeSet<Vec<u8>> = [b"Notes.txt".to_vec(), b"notes.txt".to_vec()]
        .into_iter()
        .collect();
    let err = filter_changed_paths(
        &ambiguous_changed,
        &[b"NOTES.TXT".to_vec()],
        &[],
        true,
        "abcd",
    )
    .unwrap_err();
    assert!(
        matches!(err, CliError::Kernel(KernelError::InvalidParams(msg)) if msg.contains("ambiguous")),
        "unexpected error: {err:?}"
    );
}

#[test]
fn scope_pattern_validation_accepts_relative_globs_and_rejects_bad_inputs() {
    assert_eq!(normalize_scope_pattern("docs/**").unwrap(), b"docs/**");
    assert_eq!(normalize_scope_pattern("./docs/**").unwrap(), b"docs/**");
    assert_eq!(
        normalize_scope_pattern("crates/./a/*.rs").unwrap(),
        b"crates/a/*.rs"
    );
    assert_eq!(
        normalize_scope_pattern("Cargo.lock").unwrap(),
        b"Cargo.lock"
    );

    for bad in [
        "",
        ".",
        "./",
        "../outside",
        "docs/../outside",
        "/etc/passwd",
        "\\etc\\passwd",
        "C:/Windows/System32",
        "docs\\**",
        "docs/",
        "docs//guide.md",
        "!Cargo.lock",
        "docs/\0bad",
    ] {
        assert!(
            matches!(normalize_scope_pattern(bad), Err(CliError::BadAgentArgs(_))),
            "expected BadAgentArgs for {bad:?}"
        );
    }
}

#[test]
fn build_delegation_patterns_defaults_to_wildcard_only_when_scope_omitted() {
    assert_eq!(
        build_delegation_patterns(&[], &[]).unwrap(),
        vec![b"**".to_vec()]
    );
    assert_eq!(
        build_delegation_patterns(&["docs/**".to_owned()], &[]).unwrap(),
        vec![b"docs/**".to_vec()]
    );
    assert_eq!(
        build_delegation_patterns(
            &["crates/**".to_owned(), "docs/**".to_owned()],
            &["Cargo.lock".to_owned(), ".github/**".to_owned()],
        )
        .unwrap(),
        vec![
            b"crates/**".to_vec(),
            b"docs/**".to_vec(),
            b"!Cargo.lock".to_vec(),
            b"!.github/**".to_vec(),
        ]
    );
    assert_eq!(
        build_delegation_patterns(&[], &["Cargo.lock".to_owned()]).unwrap(),
        vec![b"**".to_vec(), b"!Cargo.lock".to_vec()]
    );
}

#[test]
fn run_metadata_atomic_write_read_missing_and_malformed_handling() {
    let mut f = fixture();
    init(&mut f);
    let run = [0x42; 16];
    let run_dir = f.repo.dir().join("runs").join(hex::encode(run));
    fs::create_dir_all(&run_dir).unwrap();

    // Missing metadata file returns default (all None).
    assert_eq!(read_run_metadata(&f.repo, &run), RunMetadata::default());

    // Initial write without exit code, then atomic update with exit code.
    let initial = RunMetadata {
        description: Some("Fix tests".to_owned()),
        command: Some(vec!["cargo".to_owned(), "test".to_owned()]),
        exit_code: None,
    };
    write_run_metadata(&f.repo, &run, &initial).unwrap();
    assert_eq!(read_run_metadata(&f.repo, &run), initial);

    let updated = RunMetadata {
        exit_code: Some(-1_073_741_819),
        ..initial
    };
    write_run_metadata(&f.repo, &run, &updated).unwrap();
    assert_eq!(read_run_metadata(&f.repo, &run), updated);

    // No temp files left behind in run directory.
    let entries: Vec<String> = fs::read_dir(&run_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(entries, vec!["metadata".to_owned()]);

    // Malformed metadata file returns default cleanly.
    fs::write(run_dir.join("metadata"), b"corrupt-metadata-bytes").unwrap();
    assert_eq!(read_run_metadata(&f.repo, &run), RunMetadata::default());

    // Oversized metadata file returns default cleanly.
    fs::write(run_dir.join("metadata"), vec![b'x'; 70_000]).unwrap();
    assert_eq!(read_run_metadata(&f.repo, &run), RunMetadata::default());
}

#[test]
fn expired_delegation_retains_metadata_exit_code_in_run_summary() {
    let mut f = fixture();
    init(&mut f);
    let run = [0x99; 16];
    let agent = agent_within(&f, run, 0, 1);
    let Signer::Agent { delegation, .. } = &agent else {
        panic!("expected agent signer");
    };
    publish_delegation(&f.repo, &run, delegation, f.device.key().public()).unwrap();
    let view_id = f.idx.current_view().unwrap().clone();
    let start_id = append_raw_op(
        &f.repo,
        &agent,
        op_type::RUN_START,
        Some(run),
        vec![view_id.clone()],
        vec![view_id],
    );
    let (mut idx, _) = OpIndex::open(&f.repo).unwrap();

    let meta = RunMetadata {
        description: Some("Long-running task".to_owned()),
        command: Some(vec!["cargo".to_owned(), "test".to_owned()]),
        exit_code: Some(9),
    };
    write_run_metadata(&f.repo, &run, &meta).unwrap();

    // Delegation already expired, so end_run records nothing and returns AgentWindow.
    let err = end_run(&f.repo, &mut idx, &agent, false).unwrap_err();
    assert!(matches!(err, CliError::AgentWindow), "{err}");
    assert!(idx.run_is_open(&start_id));

    let start = idx
        .ops()
        .iter()
        .find(|op| op.op_id == start_id)
        .expect("start op");
    let end = run_end(&idx, start);
    let summary = summarize_run(&f.repo, &idx, start, end).unwrap();
    assert_eq!(summary.status, RunStatus::Dead);
    assert_eq!(summary.description.as_deref(), Some("Long-running task"));
    assert_eq!(
        summary.command.as_deref(),
        Some(&["cargo".to_owned(), "test".to_owned()][..])
    );
    assert_eq!(summary.exit_code, Some(9));
}

#[test]
fn check_args_validates_message_length_bounds() {
    let base_args = |message: Option<String>| AgentArgs {
        subcommand: None,
        profile: None,
        name: None,
        hours: None,
        scope: vec![],
        deny_path: vec![],
        message,
        no_default_deny: false,
        allow_expired_exit: false,
        result_json: None,
        command: vec![OsString::from("true")],
    };
    assert!(check_args(&base_args(None)).is_ok());
    assert!(check_args(&base_args(Some("Fix tests".to_owned()))).is_ok());
    assert!(check_args(&base_args(Some("x".repeat(4096)))).is_ok());
    assert!(matches!(
        check_args(&base_args(Some(String::new()))),
        Err(CliError::BadAgentArgs(_))
    ));
    assert!(matches!(
        check_args(&base_args(Some("x".repeat(4097)))),
        Err(CliError::BadAgentArgs(_))
    ));
    let mut empty_result_json = base_args(None);
    empty_result_json.result_json = Some(std::path::PathBuf::new());
    assert!(matches!(
        check_args(&empty_result_json),
        Err(CliError::BadAgentArgs(_))
    ));
}
