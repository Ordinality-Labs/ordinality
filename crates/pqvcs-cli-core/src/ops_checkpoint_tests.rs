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
