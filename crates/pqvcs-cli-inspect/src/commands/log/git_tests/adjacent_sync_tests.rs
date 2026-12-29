use super::super::IndexedOp;
use super::{
    fixture, init, op_type, plain_commit_body, record, revision, store_commit, view, ChangeId,
    CountingStore, Fixture, GitSyncRecord, HeadState, Listing, ObjectId, OpsQuery, Origin, FORMAT,
};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::store::ObjectStore;

struct MultiSyncFixture {
    f: Fixture,
    sync_ids: Vec<ObjectId>,
    commit_ids: Vec<ObjectId>,
    git_ops: Vec<IndexedOp>,
}

fn multi_sync_fixture() -> MultiSyncFixture {
    let mut f = fixture();
    let wc = init(&mut f);
    let rev = revision(&f.repo, ChangeId([15; 16]), None, b"sync target");
    let imported_view = view(&wc, Some(&rev));

    let mut sync_ids = Vec::new();
    let mut commit_ids = Vec::new();
    let mut main_git = None;

    for i in 0..4u8 {
        let is_first = i == 0;
        let origin = if is_first {
            Origin::Observed
        } else {
            Origin::Exported
        };
        let (git, cid) = store_commit(&f, &rev, plain_commit_body(&format!("s{i}")), origin);
        let main = main_git.get_or_insert_with(|| git.clone()).clone();
        let mut refs = vec![(b"refs/heads/main".to_vec(), main)];
        if !is_first {
            refs.push((b"refs/heads/topic".to_vec(), git));
        }
        let revisions = if is_first { vec![rev.clone()] } else { vec![] };
        let sync = GitSyncRecord::new(
            FORMAT,
            HeadState::Attached(b"refs/heads/main".to_vec()),
            refs,
            vec![cid.clone()],
            revisions,
        )
        .unwrap();
        let sid = f.repo.store().put(&sync.encode().unwrap()).unwrap();
        let op_kind = if is_first {
            op_type::GIT_IMPORT
        } else {
            op_type::GIT_EXPORT
        };
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_kind,
            &imported_view,
            std::slice::from_ref(&sid),
            None,
        )
        .unwrap();
        sync_ids.push(sid);
        commit_ids.push(cid);
    }

    let git_ops = f
        .idx
        .ops()
        .iter()
        .filter(|op| matches!(op.op_type, op_type::GIT_IMPORT | op_type::GIT_EXPORT))
        .cloned()
        .collect();

    MultiSyncFixture {
        f,
        sync_ids,
        commit_ids,
        git_ops,
    }
}

#[test]
fn bounded_operations_reads_only_adjacent_syncs_and_zero_commits() {
    let m = multi_sync_fixture();
    let query = |limit| OpsQuery {
        limit,
        op_type: None,
        author: None,
        since_ms: None,
        until_ms: None,
        reverse: false,
    };

    // limit=1 displays only sync 3: reads sync 2 and sync 3 once; older syncs and all commits read 0 times.
    let counted = CountingStore::new(m.f.repo.store());
    let mut listing = Listing::open_with_store(&m.f.repo, &counted, &m.f.idx, |_| None).unwrap();
    let out = listing.operations(&query(1)).unwrap();
    assert!(
        out.contains("exported 1 commit; ref changes since previous sync: refs/heads/topic"),
        "{out}"
    );
    assert_eq!(
        [0, 1, 2, 3].map(|i| counted.get_count_for(&m.sync_ids[i])),
        [0, 0, 1, 1]
    );
    assert!(m.commit_ids.iter().all(|c| counted.get_count_for(c) == 0));

    // limit=2 displays sync 3 and sync 2: shared predecessor sync 2 is decoded at most once, sync 0 read 0 times.
    let counted = CountingStore::new(m.f.repo.store());
    let mut listing = Listing::open_with_store(&m.f.repo, &counted, &m.f.idx, |_| None).unwrap();
    let out = listing.operations(&query(2)).unwrap();
    assert!(
        out.contains("exported 1 commit; ref changes since previous sync: refs/heads/topic"),
        "{out}"
    );
    assert_eq!(
        [0, 1, 2, 3].map(|i| counted.get_count_for(&m.sync_ids[i])),
        [0, 1, 1, 1]
    );
    assert!(m.commit_ids.iter().all(|c| counted.get_count_for(c) == 0));
}

#[test]
fn git_operation_info_handles_first_and_subsequent_syncs_without_history_replay() {
    let m = multi_sync_fixture();

    // First sync (sync_index == 0) reads only sync 0 and reports HEAD + initial refs.
    let counted = CountingStore::new(m.f.repo.store());
    let mut listing = Listing::open_with_store(&m.f.repo, &counted, &m.f.idx, |_| None).unwrap();
    let first = listing.git_operation_info(&m.git_ops[0]).unwrap().unwrap();
    assert_eq!(first.commits, 1);
    assert_eq!(
        first.refs_since_previous_sync,
        vec![b"HEAD".to_vec(), b"refs/heads/main".to_vec()]
    );
    assert_eq!(
        [0, 1, 2, 3].map(|i| counted.get_count_for(&m.sync_ids[i])),
        [1, 0, 0, 0]
    );
    assert!(m.commit_ids.iter().all(|c| counted.get_count_for(c) == 0));

    // Subsequent sync reads only itself and its immediate predecessor, and caches repeated lookups.
    let counted = CountingStore::new(m.f.repo.store());
    let mut listing = Listing::open_with_store(&m.f.repo, &counted, &m.f.idx, |_| None).unwrap();
    let latest = listing.git_operation_info(&m.git_ops[3]).unwrap().unwrap();
    assert_eq!(latest.commits, 1);
    assert_eq!(
        latest.refs_since_previous_sync,
        vec![b"refs/heads/topic".to_vec()]
    );
    let _ = listing.git_operation_info(&m.git_ops[3]).unwrap().unwrap();
    assert_eq!(
        [0, 1, 2, 3].map(|i| counted.get_count_for(&m.sync_ids[i])),
        [0, 0, 1, 1]
    );
    assert!(m.commit_ids.iter().all(|c| counted.get_count_for(c) == 0));
}
