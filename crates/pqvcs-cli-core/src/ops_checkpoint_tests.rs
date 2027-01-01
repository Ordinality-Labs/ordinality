//! Unit tests for compact compressed v4 `.ord/opindex.cache` codec, size caps,
//! and settled-prefix tail validation.

use std::sync::{Arc, Mutex};

use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::history::{Change, ChangeId, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use crate::keys::Signer;
use crate::ops::{record, OpIndex};
use crate::ops_checkpoint_codec::{
    checkpoint_path, read_checkpoint_with_limits, write_checkpoint_with_limits, CHECKPOINT_MAGIC,
    MAX_CHECKPOINT_BYTES, MAX_CHECKPOINT_UNCOMPRESSED_BYTES,
};
use crate::repo::{LockMode, Repo};
use crate::stderr;
use crate::test_tmp::temp_root;

struct TestDir(std::path::PathBuf);

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn init_test_repo(tag: &str) -> (TestDir, Repo, Signer, OpIndex) {
    let dir = temp_root().join(format!(
        "{tag}-{}-{}",
        std::process::id(),
        hex::encode(ChangeId::random().unwrap().0)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let repo = Repo::init(&dir, HashAlgorithm::Sha384, Profile::Default).unwrap();
    let device = Signer::Device(KeyPair::generate(Profile::Default).unwrap());
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let tree = repo.store().put(&Tree::empty().encode().unwrap()).unwrap();
    let change = Change {
        id: ChangeId([1; 16]),
        parents: vec![],
        predecessors: vec![],
        tree,
        description: b"init".to_vec(),
        time: 0,
    };
    let rev = repo.store().put(&change.encode().unwrap()).unwrap();
    let view = View::new(rev.clone(), vec![]).unwrap();
    record(
        &repo,
        &mut idx,
        &device,
        op_type::INIT,
        &view,
        std::slice::from_ref(&rev),
        None,
    )
    .unwrap();
    (TestDir(dir), repo, device, idx)
}

#[test]
fn oversized_compressed_and_uncompressed_limits_warn_and_skip_or_fall_back() {
    let (_dir, repo, _device, idx) = init_test_repo("ckpt-v4-limits");
    let path = checkpoint_path(&repo);
    assert!(path.is_file());
    let valid_bytes = std::fs::read(&path).unwrap();
    assert!(valid_bytes.starts_with(CHECKPOINT_MAGIC));

    // 1. Write compressed limit exceeded -> warns and skips writing.
    std::fs::remove_file(&path).unwrap();
    let buf = Arc::new(Mutex::new(Vec::new()));
    {
        let _guard = stderr::bind(Arc::clone(&buf));
        write_checkpoint_with_limits(
            &repo,
            idx.log_file().unwrap(),
            idx.index_data(),
            idx.chain_state.as_ref(),
            32,
            MAX_CHECKPOINT_UNCOMPRESSED_BYTES,
        );
    }
    assert!(
        !path.exists(),
        "oversized compressed checkpoint must not be written"
    );
    let msg = String::from_utf8(buf.lock().unwrap().clone()).unwrap();
    assert!(
        msg.contains("compressed size") && msg.contains("skipping cache write"),
        "expected compressed size warning, got: {msg}"
    );

    // 2. Write uncompressed limit exceeded -> warns and skips writing.
    let buf = Arc::new(Mutex::new(Vec::new()));
    {
        let _guard = stderr::bind(Arc::clone(&buf));
        write_checkpoint_with_limits(
            &repo,
            idx.log_file().unwrap(),
            idx.index_data(),
            idx.chain_state.as_ref(),
            MAX_CHECKPOINT_BYTES,
            16,
        );
    }
    assert!(
        !path.exists(),
        "oversized uncompressed checkpoint must not be written"
    );
    let msg = String::from_utf8(buf.lock().unwrap().clone()).unwrap();
    assert!(
        msg.contains("uncompressed payload") && msg.contains("skipping cache write"),
        "expected uncompressed payload warning, got: {msg}"
    );

    // Restore valid checkpoint on disk.
    std::fs::write(&path, &valid_bytes).unwrap();

    // 3. Read compressed limit exceeded -> warns and returns None.
    let buf = Arc::new(Mutex::new(Vec::new()));
    let loaded = {
        let _guard = stderr::bind(Arc::clone(&buf));
        read_checkpoint_with_limits(&repo, 32, MAX_CHECKPOINT_UNCOMPRESSED_BYTES)
    };
    assert!(loaded.is_none());
    let msg = String::from_utf8(buf.lock().unwrap().clone()).unwrap();
    assert!(
        msg.contains("exceeds the 32-byte cache limit"),
        "expected read compressed limit warning, got: {msg}"
    );

    // 4. Read uncompressed decode limit exceeded -> warns and returns None.
    let buf = Arc::new(Mutex::new(Vec::new()));
    let loaded = {
        let _guard = stderr::bind(Arc::clone(&buf));
        read_checkpoint_with_limits(&repo, MAX_CHECKPOINT_BYTES, 16)
    };
    assert!(loaded.is_none());
    let msg = String::from_utf8(buf.lock().unwrap().clone()).unwrap();
    assert!(
        msg.contains("exceeds the 16-byte decode limit"),
        "expected read uncompressed limit warning, got: {msg}"
    );

    // 5. Normal read with default limits succeeds cleanly.
    let loaded = read_checkpoint_with_limits(
        &repo,
        MAX_CHECKPOINT_BYTES,
        MAX_CHECKPOINT_UNCOMPRESSED_BYTES,
    );
    assert!(loaded.is_some());

    // Keep repo lock alive until the end.
    assert_eq!(repo.lock_mode(), LockMode::Write);
}

#[test]
fn lazy_git_sync_count_and_last_git_sync_match_with_and_without_streamed_tail() {
    use pqvcs_kernel::git::{GitSyncRecord, HeadState, ObjectFormat};

    let (_dir, repo, device, mut idx) = init_test_repo("ckpt-v5-git-sync-count");
    let put_sync = |branch: &[u8]| {
        let sync = GitSyncRecord::new(
            ObjectFormat::Sha1,
            HeadState::Unborn(branch.to_vec()),
            vec![],
            vec![],
            vec![],
        )
        .unwrap();
        repo.store().put(&sync.encode().unwrap()).unwrap()
    };

    // 0 syncs: lazy read-only open reports count 0 and None without hydrating.
    let (ro0, _) = OpIndex::open_read_only(&repo).unwrap();
    assert!(!ro0.is_full_index_loaded());
    assert_eq!(ro0.git_sync_count(), 0);
    assert_eq!(ro0.last_git_sync(), None);
    assert!(!ro0.is_full_index_loaded());

    // Record 2 git syncs so the v5 checkpoint header stores git_sync_count = 2.
    let view_id = idx.current_view().unwrap().clone();
    let view = View::decode(&repo.store().get(&view_id).unwrap()).unwrap();
    let sync1 = put_sync(b"refs/heads/main");
    record(
        &repo,
        &mut idx,
        &device,
        op_type::GIT_IMPORT,
        &view,
        std::slice::from_ref(&sync1),
        None,
    )
    .unwrap();
    let sync2 = put_sync(b"refs/heads/topic");
    record(
        &repo,
        &mut idx,
        &device,
        op_type::GIT_EXPORT,
        &view,
        std::slice::from_ref(&sync2),
        None,
    )
    .unwrap();

    let ckpt_path = checkpoint_path(&repo);
    let ckpt_at_two = std::fs::read(&ckpt_path).unwrap();
    assert!(ckpt_at_two.starts_with(CHECKPOINT_MAGIC));

    let (ro2, _) = OpIndex::open_read_only(&repo).unwrap();
    assert!(!ro2.is_full_index_loaded());
    assert_eq!(ro2.git_sync_count(), 2);
    assert_eq!(ro2.last_git_sync(), Some(&sync2));
    assert!(!ro2.is_full_index_loaded());

    // Append a non-sync op and a 3rd git sync, then restore the stale v5 cache
    // so open_read_only streams the tail operations over header.git_sync_count.
    let tree = repo.store().put(&Tree::empty().encode().unwrap()).unwrap();
    let next_change = Change {
        id: ChangeId([2; 16]),
        parents: vec![],
        predecessors: vec![],
        tree,
        description: b"tail".to_vec(),
        time: 1,
    };
    let next_rev = repo.store().put(&next_change.encode().unwrap()).unwrap();
    let next_view = View::new(next_rev.clone(), vec![]).unwrap();
    record(
        &repo,
        &mut idx,
        &device,
        op_type::SNAPSHOT,
        &next_view,
        std::slice::from_ref(&next_rev),
        None,
    )
    .unwrap();
    let sync3 = put_sync(b"refs/heads/tail");
    record(
        &repo,
        &mut idx,
        &device,
        op_type::GIT_IMPORT,
        &next_view,
        std::slice::from_ref(&sync3),
        None,
    )
    .unwrap();
    std::fs::write(&ckpt_path, &ckpt_at_two).unwrap();

    let (uncached, _) = OpIndex::open_read_only_uncached(&repo).unwrap();
    let (ro3, _) = OpIndex::open_read_only(&repo).unwrap();
    assert!(!ro3.is_full_index_loaded());
    assert_eq!(ro3.git_sync_count(), 3);
    assert_eq!(ro3.git_sync_count(), uncached.git_sync_count());
    assert_eq!(ro3.last_git_sync(), Some(&sync3));
    assert_eq!(ro3.last_git_sync(), uncached.last_git_sync());
    assert!(!ro3.is_full_index_loaded());
}

fn make_agent_signer_for_ckpt_test(repo: &Repo, device: &Signer, run: [u8; 16]) -> Signer {
    use pqvcs_kernel::clock::{Clock, SystemClock};
    use pqvcs_kernel::record::{ActionType, DelegationRecord, DelegationScope, SignedRecord};

    let Signer::Device(device_key) = device else {
        panic!("expected device signer");
    };
    let profile = repo.config().profile;
    let (agent_key, _secret) = KeyPair::generate_exportable(profile).unwrap();
    let now = SystemClock.now();
    let delegation = DelegationRecord {
        delegator: device_key.key_id(),
        agent_public_key: agent_key.public().clone(),
        workload: b"local:ckpt-test-agent".to_vec(),
        agent_run: run.to_vec(),
        scopes: vec![DelegationScope {
            repository: repo.config().repository.to_vec(),
            patterns: vec![b"**".to_vec()],
            actions: vec![ActionType::Land],
        }],
        not_before: now.saturating_sub(1_000),
        expiry: now.saturating_add(3_600_000),
    };
    let signed = SignedRecord::sign(&delegation, device_key, profile).unwrap();
    crate::keys::publish_delegation(repo, &run, &signed, device_key.public()).unwrap();
    Signer::Agent {
        key: agent_key,
        delegation_id: signed.entry_id(repo.config().hash),
        delegation: signed,
        run,
    }
}

#[test]
fn lazy_has_open_agent_runs_is_o1_when_closed_and_detects_open_and_tail_runs() {
    let (_dir, repo, device, mut idx) = init_test_repo("ckpt-v6-open-runs");
    let ckpt_path = checkpoint_path(&repo);
    let view_id = idx.current_view().unwrap().clone();
    let view = View::decode(&repo.store().get(&view_id).unwrap()).unwrap();

    // 1. Fresh repo with no runs: answers false in O(1) without hydrating.
    let loads_before = OpIndex::thread_full_index_load_count();
    let (ro0, _) = OpIndex::open_read_only(&repo).unwrap();
    assert!(!ro0.has_open_agent_runs());
    assert!(!ro0.is_full_index_loaded());
    assert_eq!(OpIndex::thread_full_index_load_count(), loads_before);

    let ckpt_before_run = std::fs::read(&ckpt_path).unwrap();
    assert!(ckpt_before_run.starts_with(CHECKPOINT_MAGIC));

    // 2. Record RUN_START; both up-to-date cache and stale cache (tail RUN_START) report true.
    let run1 = [0x11; 16];
    let agent1 = make_agent_signer_for_ckpt_test(&repo, &device, run1);
    let _start1 = record(
        &repo,
        &mut idx,
        &agent1,
        op_type::RUN_START,
        &view,
        &[],
        None,
    )
    .unwrap();
    let ckpt_open_run = std::fs::read(&ckpt_path).unwrap();

    let (ro_open, _) = OpIndex::open_read_only(&repo).unwrap();
    assert!(ro_open.has_open_agent_runs());

    std::fs::write(&ckpt_path, &ckpt_before_run).unwrap();
    let (ro_tail_start, _) = OpIndex::open_read_only(&repo).unwrap();
    assert!(ro_tail_start.has_open_agent_runs());
    std::fs::write(&ckpt_path, &ckpt_open_run).unwrap();

    // 3. Close run1 via RUN_END; up-to-date cache answers false in O(1) without hydrating,
    //    and stale cache (header=true, tail=RUN_END) also accurately returns false.
    let _end1 = record(&repo, &mut idx, &agent1, op_type::RUN_END, &view, &[], None).unwrap();
    let ckpt_closed_end = std::fs::read(&ckpt_path).unwrap();

    let loads_before = OpIndex::thread_full_index_load_count();
    let (ro_ended, _) = OpIndex::open_read_only(&repo).unwrap();
    assert!(!ro_ended.has_open_agent_runs());
    assert!(!ro_ended.is_full_index_loaded());
    assert_eq!(OpIndex::thread_full_index_load_count(), loads_before);

    std::fs::write(&ckpt_path, &ckpt_open_run).unwrap();
    let (ro_tail_end, _) = OpIndex::open_read_only(&repo).unwrap();
    assert!(!ro_tail_end.has_open_agent_runs());
    std::fs::write(&ckpt_path, &ckpt_closed_end).unwrap();

    // 4. Start run2 and close it via device RUN_CLOSED; up-to-date cache answers false in O(1).
    let run2 = [0x22; 16];
    let agent2 = make_agent_signer_for_ckpt_test(&repo, &device, run2);
    let start2 = record(
        &repo,
        &mut idx,
        &agent2,
        op_type::RUN_START,
        &view,
        &[],
        None,
    )
    .unwrap();
    let _closed2 = record(
        &repo,
        &mut idx,
        &device,
        op_type::RUN_CLOSED,
        &view,
        &[],
        Some(&start2),
    )
    .unwrap();

    let loads_before = OpIndex::thread_full_index_load_count();
    let (ro_closed2, _) = OpIndex::open_read_only(&repo).unwrap();
    assert!(!ro_closed2.has_open_agent_runs());
    assert!(!ro_closed2.is_full_index_loaded());
    assert_eq!(OpIndex::thread_full_index_load_count(), loads_before);
}

#[test]
fn compacted_checkpoint_log_detects_open_agent_run_across_boundary() {
    use pqvcs_kernel::hash::ObjectId;
    use pqvcs_kernel::log::OpLogFile;
    use pqvcs_kernel::record::{
        CheckpointAgentRun, LocalOperationRecord, OpCheckpointState, SignedRecord, StoredRecord,
    };

    let (_dir, repo, device, idx) = init_test_repo("ckpt-v6-compacted-open-run");
    let alg = repo.config().hash;
    let view_id = idx.current_view().unwrap().clone();
    let view = View::decode(&repo.store().get(&view_id).unwrap()).unwrap();
    let prev_op_id = idx.ops().last().unwrap().op_id.clone();
    drop(idx);

    let run = [0x33; 16];
    let agent = make_agent_signer_for_ckpt_test(&repo, &device, run);
    let pruned_start_id = ObjectId::of_encoded(alg, b"pruned-run-start");
    let ckpt_state = OpCheckpointState {
        pruned_count: 1,
        boundary_op_id: prev_op_id.clone(),
        signer_heads: vec![(device.key().key_id(), prev_op_id.digest().to_vec())],
        git_sync_point: None,
        git_commit_records: vec![],
        open_agent_runs: vec![CheckpointAgentRun {
            run_id: run.to_vec(),
            start_op_id: pruned_start_id,
        }],
        active_stashes: vec![],
        referenced_pruned_ops: vec![],
    };
    let state_blob = ckpt_state.to_blob().unwrap();
    let state_blob_id = repo.store().put(&state_blob.encode().unwrap()).unwrap();

    let ckpt_op = LocalOperationRecord {
        repository: repo.config().repository.to_vec(),
        signer: device.key().key_id(),
        operation_type: op_type::CHECKPOINT,
        inputs: vec![],
        outputs: vec![view_id, state_blob_id],
        previous: prev_op_id.digest().to_vec(),
        client_time: 1,
        agent_run: None,
        delegation: None,
    };
    let signed = SignedRecord::sign(&ckpt_op, device.key(), repo.config().profile).unwrap();
    let stored = StoredRecord::from_signed(&signed);

    // Replace `.ord/oplog` with a compacted log starting at `op_type::CHECKPOINT`
    // and remove the old cache so `OpIndex::open` builds a fresh v6 cache.
    let oplog_path = repo.dir().join("oplog");
    let _ = std::fs::remove_file(&oplog_path);
    let _ = std::fs::remove_file(checkpoint_path(&repo));
    {
        let (mut log, _) = OpLogFile::open(&oplog_path).unwrap();
        log.append(&stored).unwrap();
    }

    let (mut rw, _) = OpIndex::open(&repo).unwrap();
    assert!(rw.has_open_agent_runs());

    // Lazy read-only open must NOT return false for a compacted log with an open run.
    let (ro_open, _) = OpIndex::open_read_only(&repo).unwrap();
    assert!(ro_open.has_open_agent_runs());

    // Ending the carried-over run clears `has_open_agent_runs`.
    let _end = record(&repo, &mut rw, &agent, op_type::RUN_END, &view, &[], None).unwrap();
    let (ro_closed, _) = OpIndex::open_read_only(&repo).unwrap();
    assert!(!ro_closed.has_open_agent_runs());
}
