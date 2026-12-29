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
