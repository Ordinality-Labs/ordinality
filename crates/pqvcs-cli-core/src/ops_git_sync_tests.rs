//! Unit tests for skipping `GIT_EXPORT` deferral, legacy v6 checkpoint
//! filtering, `OpIndex::creator` fast-path lookups, and `created_revisions`
//! hydration behavior.

use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{GitSyncRecord, HeadState, ObjectFormat};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use crate::keys::Signer;
use crate::ops::{record, OpIndex};
use crate::ops_checkpoint_codec::{
    checkpoint_path, read_checkpoint_with_limits, write_checkpoint_with_limits,
    MAX_CHECKPOINT_BYTES, MAX_CHECKPOINT_UNCOMPRESSED_BYTES,
};
use crate::repo::Repo;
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
    let rev = put_test_change(&repo, 1, b"init");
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

fn put_test_change(repo: &Repo, id_byte: u8, desc: &[u8]) -> ObjectId {
    let tree = repo.store().put(&Tree::empty().encode().unwrap()).unwrap();
    let change = Change {
        id: ChangeId([id_byte; 16]),
        parents: vec![],
        predecessors: vec![],
        tree,
        description: desc.to_vec(),
        time: u64::from(id_byte),
    };
    repo.store().put(&change.encode().unwrap()).unwrap()
}

fn put_test_git_sync(repo: &Repo, branch: &[u8], revisions: Vec<ObjectId>) -> ObjectId {
    let sync = GitSyncRecord::new(
        ObjectFormat::Sha1,
        HeadState::Unborn(branch.to_vec()),
        vec![],
        vec![],
        revisions,
    )
    .unwrap();
    repo.store().put(&sync.encode().unwrap()).unwrap()
}

#[test]
fn git_export_is_not_deferred_across_replay_tail_refresh_and_checkpoint_decode() {
    let (_dir, repo, device, mut idx) = init_test_repo("git-export-no-deferral");
    let init_rev = idx.ops()[0].created[0].clone();

    let rev1 = put_test_change(&repo, 2, b"save-1");
    let view1 = View::new(rev1.clone(), vec![]).unwrap();
    record(
        &repo,
        &mut idx,
        &device,
        op_type::SNAPSHOT,
        &view1,
        std::slice::from_ref(&rev1),
        None,
    )
    .unwrap();
    let export1 = put_test_git_sync(&repo, b"refs/heads/main", vec![]);
    record(
        &repo,
        &mut idx,
        &device,
        op_type::GIT_EXPORT,
        &view1,
        std::slice::from_ref(&export1),
        None,
    )
    .unwrap();

    let ckpt_path = checkpoint_path(&repo);
    let ckpt_at_export1 = std::fs::read(&ckpt_path).unwrap();

    let rev2 = put_test_change(&repo, 3, b"save-2");
    let view2 = View::new(rev2.clone(), vec![]).unwrap();
    record(
        &repo,
        &mut idx,
        &device,
        op_type::SNAPSHOT,
        &view2,
        std::slice::from_ref(&rev2),
        None,
    )
    .unwrap();
    let export2 = put_test_git_sync(&repo, b"refs/heads/main", vec![]);
    record(
        &repo,
        &mut idx,
        &device,
        op_type::GIT_EXPORT,
        &view2,
        std::slice::from_ref(&export2),
        None,
    )
    .unwrap();

    let expected_entries = vec![
        (op_type::GIT_EXPORT, export1.clone()),
        (op_type::GIT_EXPORT, export2.clone()),
    ];
    let expected_syncs = vec![export1, export2];

    // 1. Byte-0 read-only replay leaves `unhydrated_git_syncs` empty while keeping sync tables complete.
    let (uncached, _) = OpIndex::open_read_only_uncached(&repo).unwrap();
    assert!(uncached.index_data().unhydrated_git_syncs.is_empty());
    assert_eq!(uncached.git_sync_entries(), expected_entries.as_slice());
    assert_eq!(uncached.git_syncs(), expected_syncs.as_slice());
    assert_eq!(uncached.creator(&init_rev).map(|op| op.position), Some(0));
    assert_eq!(uncached.creator(&rev1).map(|op| op.position), Some(1));
    assert!(uncached.created_revisions(2).is_empty());
    assert!(uncached.created_revisions(4).is_empty());
    assert!(uncached.hydrated.get().is_none());

    // 2. Warm v6 checkpoint decode leaves `unhydrated_git_syncs` empty.
    let (ro_warm, _) = OpIndex::open_read_only(&repo).unwrap();
    assert_eq!(ro_warm.creator(&init_rev).map(|op| op.position), Some(0));
    assert!(ro_warm.index_data().unhydrated_git_syncs.is_empty());
    assert_eq!(ro_warm.git_sync_entries(), expected_entries.as_slice());
    assert_eq!(ro_warm.git_syncs(), expected_syncs.as_slice());
    assert!(ro_warm.hydrated.get().is_none());

    // 3. Tail refresh over a stale checkpoint skips queueing trailing GIT_EXPORT.
    let ckpt_at_export2 = std::fs::read(&ckpt_path).unwrap();
    std::fs::write(&ckpt_path, &ckpt_at_export1).unwrap();
    let (ro_tail, _) = OpIndex::open_read_only(&repo).unwrap();
    assert_eq!(ro_tail.creator(&rev2).map(|op| op.position), Some(3));
    assert!(ro_tail.index_data().unhydrated_git_syncs.is_empty());
    assert_eq!(ro_tail.git_sync_entries(), expected_entries.as_slice());
    assert_eq!(ro_tail.git_syncs(), expected_syncs.as_slice());
    assert!(ro_tail.hydrated.get().is_none());

    // 4. Write-path byte-0 replay (no cache) also leaves `unhydrated_git_syncs` empty.
    std::fs::remove_file(&ckpt_path).unwrap();
    let (rw_cold, _) = OpIndex::open(&repo).unwrap();
    assert!(rw_cold.index_data().unhydrated_git_syncs.is_empty());
    assert_eq!(rw_cold.git_sync_entries(), expected_entries.as_slice());
    assert_eq!(rw_cold.git_syncs(), expected_syncs.as_slice());

    std::fs::write(&ckpt_path, &ckpt_at_export2).unwrap();
}

#[test]
fn legacy_v6_checkpoint_filters_git_export_from_unhydrated_git_syncs_on_decode() {
    let (_dir, repo, device, mut idx) = init_test_repo("legacy-v6-filter-git-export");
    let init_rev = idx.ops()[0].created[0].clone();

    let rev1 = put_test_change(&repo, 4, b"snap-1");
    let view1 = View::new(rev1.clone(), vec![]).unwrap();
    record(
        &repo,
        &mut idx,
        &device,
        op_type::SNAPSHOT,
        &view1,
        std::slice::from_ref(&rev1),
        None,
    )
    .unwrap();
    let export_sync = put_test_git_sync(&repo, b"refs/heads/main", vec![]);
    record(
        &repo,
        &mut idx,
        &device,
        op_type::GIT_EXPORT,
        &view1,
        std::slice::from_ref(&export_sync),
        None,
    )
    .unwrap();

    // Synthesize a legacy v6 checkpoint whose `unhydrated_git_syncs` still lists the GIT_EXPORT at pos 2.
    idx.eager_mut()
        .unwrap()
        .index
        .unhydrated_git_syncs
        .push((2, export_sync.clone()));
    write_checkpoint_with_limits(
        &repo,
        idx.log_file().unwrap(),
        idx.index_data(),
        idx.chain_state.as_ref(),
        MAX_CHECKPOINT_BYTES,
        MAX_CHECKPOINT_UNCOMPRESSED_BYTES,
    );

    // Decoding the legacy v6 checkpoint drops the GIT_EXPORT entry.
    let loaded = read_checkpoint_with_limits(
        &repo,
        MAX_CHECKPOINT_BYTES,
        MAX_CHECKPOINT_UNCOMPRESSED_BYTES,
    )
    .expect("legacy v6 checkpoint must still decode");
    assert!(loaded.index.unhydrated_git_syncs.is_empty());
    assert_eq!(
        loaded.index.git_sync_entries,
        vec![(op_type::GIT_EXPORT, export_sync.clone())]
    );

    // Lazy read-only open resolves creators without hydrating.
    let (ro, _) = OpIndex::open_read_only(&repo).unwrap();
    assert_eq!(ro.creator(&init_rev).map(|op| op.position), Some(0));
    assert_eq!(ro.creator(&rev1).map(|op| op.position), Some(1));
    assert!(ro.index_data().unhydrated_git_syncs.is_empty());
    assert!(ro.hydrated.get().is_none());

    // Now add a GIT_IMPORT at pos 3 and synthesize a legacy checkpoint with BOTH
    // pos 3 (GIT_IMPORT) and pos 2 (GIT_EXPORT) in reverse order; decoding must drop
    // pos 2 and keep pos 3.
    let imported_rev = put_test_change(&repo, 5, b"imported");
    let import_view = View::new(imported_rev.clone(), vec![]).unwrap();
    let import_sync = put_test_git_sync(&repo, b"refs/heads/main", vec![imported_rev]);
    record(
        &repo,
        &mut idx,
        &device,
        op_type::GIT_IMPORT,
        &import_view,
        std::slice::from_ref(&import_sync),
        None,
    )
    .unwrap();
    {
        let unhydrated = &mut idx.eager_mut().unwrap().index.unhydrated_git_syncs;
        unhydrated.clear();
        unhydrated.push((3, import_sync.clone()));
        unhydrated.push((2, export_sync));
    }
    write_checkpoint_with_limits(
        &repo,
        idx.log_file().unwrap(),
        idx.index_data(),
        idx.chain_state.as_ref(),
        MAX_CHECKPOINT_BYTES,
        MAX_CHECKPOINT_UNCOMPRESSED_BYTES,
    );
    let loaded_mixed = read_checkpoint_with_limits(
        &repo,
        MAX_CHECKPOINT_BYTES,
        MAX_CHECKPOINT_UNCOMPRESSED_BYTES,
    )
    .expect("mixed legacy v6 checkpoint must decode");
    assert_eq!(
        loaded_mixed.index.unhydrated_git_syncs,
        vec![(3, import_sync)]
    );
}

#[test]
fn creator_fast_path_and_created_revisions_with_deferred_git_import() {
    let (_dir, repo, device, mut idx) = init_test_repo("creator-fast-path-git-import");
    let init_rev = idx.ops()[0].created[0].clone();

    // pos 1: normal snapshot before any GIT_IMPORT
    let rev_before = put_test_change(&repo, 10, b"before-import");
    let view1 = View::new(rev_before.clone(), vec![]).unwrap();
    record(
        &repo,
        &mut idx,
        &device,
        op_type::SNAPSHOT,
        &view1,
        std::slice::from_ref(&rev_before),
        None,
    )
    .unwrap();

    // pos 2: GIT_EXPORT before GIT_IMPORT
    let export_sync = put_test_git_sync(&repo, b"refs/heads/main", vec![]);
    record(
        &repo,
        &mut idx,
        &device,
        op_type::GIT_EXPORT,
        &view1,
        std::slice::from_ref(&export_sync),
        None,
    )
    .unwrap();

    // pos 3: GIT_IMPORT creating `rev_imported`
    let rev_imported = put_test_change(&repo, 11, b"imported");
    let view3 = View::new(rev_imported.clone(), vec![]).unwrap();
    let import_sync = put_test_git_sync(&repo, b"refs/heads/main", vec![rev_imported.clone()]);
    record(
        &repo,
        &mut idx,
        &device,
        op_type::GIT_IMPORT,
        &view3,
        std::slice::from_ref(&import_sync),
        None,
    )
    .unwrap();

    // pos 4: later SNAPSHOT that also lists `rev_imported` alongside `rev_after`
    let rev_after = put_test_change(&repo, 12, b"after-import");
    let view4 = View::new(rev_after.clone(), vec![]).unwrap();
    record(
        &repo,
        &mut idx,
        &device,
        op_type::SNAPSHOT,
        &view4,
        &[rev_imported.clone(), rev_after.clone()],
        None,
    )
    .unwrap();

    // Replaying uncached leaves only the GIT_IMPORT at pos 3 deferred.
    let (ro_fast, _) = OpIndex::open_read_only_uncached(&repo).unwrap();
    assert_eq!(
        ro_fast.index_data().unhydrated_git_syncs,
        vec![(3, import_sync)]
    );

    // 1. Revisions created strictly before pos 3 resolve without hydration.
    assert_eq!(ro_fast.creator(&init_rev).map(|op| op.position), Some(0));
    assert_eq!(ro_fast.creator(&rev_before).map(|op| op.position), Some(1));
    assert!(ro_fast.created_revisions(2).is_empty());
    assert_eq!(
        ro_fast.created_revisions(1),
        std::slice::from_ref(&rev_before)
    );
    assert!(
        ro_fast.hydrated.get().is_none(),
        "fast-path creator and GIT_EXPORT created_revisions must not hydrate"
    );

    // 2. Querying `rev_imported` (listed at pos 4, after deferred GIT_IMPORT at pos 3)
    //    selectively decodes the deferred GIT_IMPORT and returns the exact first creator at pos 3
    //    without triggering full index hydration.
    assert_eq!(
        ro_fast.creator(&rev_imported).map(|op| op.position),
        Some(3)
    );
    assert!(ro_fast.hydrated.get().is_none());

    // 3. Querying `rev_after` (created at pos 4 > pos 3) selectively checks the deferred GIT_IMPORT
    //    to verify ordering and returns pos 4 without triggering full index hydration.
    let (ro_after, _) = OpIndex::open_read_only_uncached(&repo).unwrap();
    assert_eq!(ro_after.creator(&rev_after).map(|op| op.position), Some(4));
    assert!(ro_after.hydrated.get().is_none());

    // 4. `created_revisions(3)` for the deferred GIT_IMPORT hydrates and returns `[rev_imported]`.
    let (ro_created, _) = OpIndex::open_read_only_uncached(&repo).unwrap();
    assert_eq!(
        ro_created.created_revisions(3),
        std::slice::from_ref(&rev_imported)
    );
    assert!(ro_created.hydrated.get().is_some());

    // 5. `revisions()` and `ensure_git_syncs_hydrated()` preserve deferred GIT_IMPORT semantics.
    let (ro_revs, _) = OpIndex::open_read_only_uncached(&repo).unwrap();
    assert_eq!(
        ro_revs.revisions(),
        &[init_rev, rev_before, rev_imported, rev_after]
    );
    assert!(ro_revs.hydrated.get().is_some());

    let (ro_ensure, _) = OpIndex::open_read_only_uncached(&repo).unwrap();
    ro_ensure.ensure_git_syncs_hydrated().unwrap();
    assert!(ro_ensure.hydrated.get().is_some());
}
