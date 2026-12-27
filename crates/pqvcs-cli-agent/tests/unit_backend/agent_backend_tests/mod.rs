use pqvcs_cli_agent::commands::agent::close::{
    close_dead_runs, end_run, end_unlaunched_run, finalize_after_child_exit,
    resolve_child_exit_after_end,
};
use pqvcs_cli_agent::commands::agent::diff::filter_changed_paths;
use pqvcs_cli_agent::commands::agent::metadata::{
    read_run_metadata, write_run_metadata, RunMetadata,
};
use pqvcs_cli_agent::commands::agent::policy::check_args;
use pqvcs_cli_agent::commands::agent::scope::build_delegation_patterns;
use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::keys::publish_delegation;
use pqvcs_cli_core::keys::Signer;
use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::ops::{record, resolve_run, run_end};
use pqvcs_cli_core::prefs::ScopeViolationAction;
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::wc::state::WcState;
use pqvcs_cli_core::wc::tree::TreeCache;
use pqvcs_cli_engine::wc;
use pqvcs_kernel::clock::Clock;
use pqvcs_kernel::clock::SystemClock;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, EntryKind, View};
use pqvcs_kernel::record::{
    op_type, ActionType, DelegationRecord, DelegationScope, LocalOperationRecord, SignedRecord,
};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_keystore::KeyStore;
use std::collections::{BTreeSet, HashMap};
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io;
mod part2;

const REVERT: ScopeViolationAction = ScopeViolationAction::Revert;

use pqvcs_kernel::crypto::{KeyPair, Profile};

use pqvcs_cli_agent::commands::agent::scope::normalize_scope_pattern;
use pqvcs_cli_agent::commands::agent::{
    changed_by_run, changed_by_run_with_cache, changed_summary_by_run, classify_run_status,
    classify_run_status_with_open, current_view, format_duration, run_is_undone, run_timeline,
    spawn_child, summarize_run, summarize_run_with_precomputed, AgentArgs, DiffStat, FileAction,
    FileChangeSummary, RunListEntry, RunListIndex, RunStatus, MAX_DIFFSTAT_BYTES,
};
use pqvcs_cli_core::keys::device_signer;
use pqvcs_cli_core::ops::test_support::{fixture, init, revision, view, Fixture, TestDir};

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

    let err = end_run(&f.repo, &mut f.idx, &agent, false, REVERT).unwrap_err();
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
        ..RunMetadata::default()
    };
    let end_result =
        finalize_after_child_exit(&f.repo, &run, &mut metadata, &agent, 100, 100, 0, REVERT);
    assert!(matches!(end_result, Err(CliError::AgentWindow)));
    assert_eq!(
        read_run_metadata(&f.repo, &run).exit_code,
        Some(0),
        "child exit code must be persisted in run metadata even on expiry"
    );

    // Default behavior returns Err(CliError::AgentWindow) even when child exited 0.
    let default_exit = resolve_child_exit_after_end(Err(CliError::AgentWindow), 0, 0, false, None);
    assert!(matches!(default_exit, Err(CliError::AgentWindow)));

    // Explicit `--allow-expired-exit` preserves the child exit status.
    assert_eq!(
        resolve_child_exit_after_end(Err(CliError::AgentWindow), 0, 0, true, None).unwrap(),
        0
    );
    assert_eq!(
        resolve_child_exit_after_end(Err(CliError::AgentWindow), 42, 42, true, None).unwrap(),
        42
    );

    // Case 2: Delegation expires during `end_run` (`now < expiry` check passed, but signer window expired).
    let mut meta = RunMetadata {
        description: None,
        command: Some(vec!["true".to_owned()]),
        ..RunMetadata::default()
    };
    let during_result =
        finalize_after_child_exit(&f.repo, &run, &mut meta, &agent, u64::MAX, 0, 0, REVERT);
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
    end_run(&f.repo, &mut f.idx, &agent, false, REVERT).unwrap();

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
