use std::cell::{Cell, RefCell};
use std::sync::Mutex;

use pqvcs_cli_core::ops::record;
use pqvcs_cli_core::ops::test_support::{fixture, init, revision, view, Fixture};
use pqvcs_cli_core::CliError;
use pqvcs_cli_git::git::mapping::{load_read_only_with_store, load_single_pass_with_store};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{
    git_object_id, GitCommitRecord, GitId, GitObjectType, GitSyncRecord, HeadState, ObjectFormat,
    Origin,
};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{ChangeId, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

const FORMAT: ObjectFormat = ObjectFormat::Sha1;

struct RecordingBatchStore<'a, S> {
    inner: &'a S,
    single_gets: Mutex<Vec<ObjectId>>,
    batches: Mutex<Vec<Vec<ObjectId>>>,
}

impl<'a, S: ObjectStore> RecordingBatchStore<'a, S> {
    fn new(inner: &'a S) -> Self {
        Self {
            inner,
            single_gets: Mutex::new(Vec::new()),
            batches: Mutex::new(Vec::new()),
        }
    }

    fn single_gets(&self) -> Vec<ObjectId> {
        self.single_gets.lock().unwrap().clone()
    }

    fn batches(&self) -> Vec<Vec<ObjectId>> {
        self.batches.lock().unwrap().clone()
    }
}

impl<S: ObjectStore> ObjectStore for RecordingBatchStore<'_, S> {
    fn put(&self, canonical_bytes: &[u8]) -> Result<ObjectId, KernelError> {
        self.inner.put(canonical_bytes)
    }

    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
        self.single_gets.lock().unwrap().push(id.clone());
        self.inner.get(id)
    }

    fn get_batch(&self, ids: &[&ObjectId]) -> Result<Vec<Vec<u8>>, KernelError> {
        self.batches
            .lock()
            .unwrap()
            .push(ids.iter().map(|&id| id.clone()).collect());
        self.inner.get_batch(ids)
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        self.inner.contains(id)
    }
}

fn store_commit_with_meta(
    f: &Fixture,
    revision: &ObjectId,
    parent: Option<&GitId>,
    change_id: Option<ChangeId>,
    message: &str,
    origin: Origin,
) -> (GitId, ObjectId) {
    let mut body = String::from("tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n");
    if let Some(parent) = parent {
        body.push_str(&format!("parent {}\n", hex::encode(parent.bytes())));
    }
    body.push_str(
        "author Test <test@example.invalid> 0 +0000\n\
         committer Test <test@example.invalid> 0 +0000\n",
    );
    if let Some(change_id) = change_id {
        body.push_str(&format!("ord-change {}\n", change_id.render()));
    }
    body.push_str(&format!("\n{message}\n"));
    let body = body.into_bytes();
    let git = git_object_id(FORMAT, GitObjectType::Commit, &body);
    let commit = GitCommitRecord::new(git.clone(), body, revision.clone(), origin, vec![]).unwrap();
    let id = f.repo.store().put(&commit.encode().unwrap()).unwrap();
    (git, id)
}

fn record_sync(f: &mut Fixture, kind: u64, view: &View, sync: &GitSyncRecord) -> ObjectId {
    let sync_id = f.repo.store().put(&sync.encode().unwrap()).unwrap();
    let _ = record(
        &f.repo,
        &mut f.idx,
        &f.device,
        kind,
        view,
        std::slice::from_ref(&sync_id),
        None,
    )
    .unwrap();
    sync_id
}

#[test]
fn replay_batches_single_sync_entry_into_three_get_batch_waves() {
    let mut f = fixture();
    let wc = init(&mut f);
    let rev1 = revision(&f.repo, ChangeId([1; 16]), None, b"rev1");
    let rev2 = revision(&f.repo, ChangeId([2; 16]), Some(&rev1), b"rev2");
    let (git1, rec1) = store_commit_with_meta(&f, &rev1, None, None, "c1", Origin::Observed);
    let (git2, rec2) = store_commit_with_meta(&f, &rev2, Some(&git1), None, "c2", Origin::Observed);
    let sync = GitSyncRecord::new(
        FORMAT,
        HeadState::Detached(git2.clone()),
        vec![],
        vec![rec1.clone(), rec2.clone()],
        vec![rev1.clone(), rev2.clone()],
    )
    .unwrap();
    let v = view(&wc, Some(&rev2));
    let sync_id = record_sync(&mut f, op_type::GIT_IMPORT, &v, &sync);

    let recorder = RecordingBatchStore::new(f.repo.store());
    let mapping = load_read_only_with_store(&f.repo, &recorder, &f.idx).unwrap();

    assert_eq!(mapping.revision_for_git(&git1), Some(&rev1));
    assert_eq!(mapping.revision_for_git(&git2), Some(&rev2));
    assert_eq!(mapping.sync_point(), Some(&sync));
    assert!(
        recorder.single_gets().is_empty(),
        "replay should use get_batch rather than single get calls"
    );
    assert_eq!(
        recorder.batches(),
        vec![vec![sync_id], vec![rec1, rec2], vec![rev1, rev2],]
    );
}

#[test]
fn replay_batches_multiple_syncs_deduplicates_changes_and_preserves_callback_order() {
    let mut f = fixture();
    let wc = init(&mut f);
    let change1 = ChangeId([11; 16]);
    let change2 = ChangeId([12; 16]);
    let rev1 = revision(&f.repo, change1, None, b"rev1");
    let rev2 = revision(&f.repo, change2, Some(&rev1), b"rev2");
    let v = view(&wc, Some(&rev2));

    // Sync 0: import rev1.
    let (git1, rec1) = store_commit_with_meta(&f, &rev1, None, None, "import c1", Origin::Observed);
    let sync1 = GitSyncRecord::new(
        FORMAT,
        HeadState::Detached(git1.clone()),
        vec![],
        vec![rec1.clone()],
        vec![rev1.clone()],
    )
    .unwrap();
    let sync1_id = record_sync(&mut f, op_type::GIT_IMPORT, &v, &sync1);

    // Sync 1: export rev1 again (duplicate revision) and rev2.
    let (git1_exp, rec1_exp) = store_commit_with_meta(
        &f,
        &rev1,
        None,
        Some(change1),
        "re-export c1",
        Origin::Exported,
    );
    let (git2_exp, rec2_exp) = store_commit_with_meta(
        &f,
        &rev2,
        Some(&git1_exp),
        Some(change2),
        "export c2",
        Origin::Exported,
    );
    let sync2 = GitSyncRecord::new(
        FORMAT,
        HeadState::Detached(git2_exp.clone()),
        vec![],
        vec![rec1_exp.clone(), rec2_exp.clone()],
        vec![],
    )
    .unwrap();
    let sync2_id = record_sync(&mut f, op_type::GIT_EXPORT, &v, &sync2);

    // Sync 2: ref-only sync with zero commits.
    let sync3 = GitSyncRecord::new(
        FORMAT,
        HeadState::Attached(b"refs/heads/main".to_vec()),
        vec![(b"refs/heads/main".to_vec(), git2_exp.clone())],
        vec![],
        vec![],
    )
    .unwrap();
    let sync3_id = record_sync(&mut f, op_type::GIT_EXPORT, &v, &sync3);

    let recorder = RecordingBatchStore::new(f.repo.store());
    let events = RefCell::new(Vec::new());
    let mapping = load_single_pass_with_store(
        &f.repo,
        &recorder,
        &f.idx,
        |idx, prev, cur| {
            events.borrow_mut().push(format!(
                "sync:{idx}:prev_some={}:commits={}",
                prev.is_some(),
                cur.commits.len()
            ));
            Ok(())
        },
        |_sync, commit_id, _commit| {
            events
                .borrow_mut()
                .push(format!("commit:{}", commit_id.render()));
            Ok(())
        },
    )
    .unwrap();

    assert_eq!(mapping.revision_for_git(&git1), Some(&rev1));
    assert_eq!(mapping.revision_for_git(&git1_exp), Some(&rev1));
    assert_eq!(mapping.revision_for_git(&git2_exp), Some(&rev2));
    assert_eq!(mapping.git_for_revision(&rev1), Some(&git1_exp));
    assert_eq!(mapping.git_for_revision(&rev2), Some(&git2_exp));
    assert_eq!(mapping.sync_point(), Some(&sync3));

    assert!(recorder.single_gets().is_empty());
    assert_eq!(
        recorder.batches(),
        vec![
            vec![sync1_id, sync2_id, sync3_id],
            vec![rec1.clone(), rec1_exp.clone(), rec2_exp.clone()],
            // rev1 is referenced twice across rec1 and rec1_exp but fetched only once.
            vec![rev1, rev2],
        ]
    );
    assert_eq!(
        events.into_inner(),
        vec![
            format!("commit:{}", rec1.render()),
            String::from("sync:0:prev_some=false:commits=1"),
            format!("commit:{}", rec1_exp.render()),
            format!("commit:{}", rec2_exp.render()),
            String::from("sync:1:prev_some=true:commits=2"),
            String::from("sync:2:prev_some=true:commits=0"),
        ]
    );
}

#[test]
fn replay_skips_empty_batches_when_entries_or_commits_are_empty() {
    let mut f = fixture();
    let wc = init(&mut f);

    // Empty sync history: zero get_batch calls.
    let empty_recorder = RecordingBatchStore::new(f.repo.store());
    let empty_mapping = load_read_only_with_store(&f.repo, &empty_recorder, &f.idx).unwrap();
    assert!(empty_mapping.sync_point().is_none());
    assert!(empty_recorder.single_gets().is_empty());
    assert!(empty_recorder.batches().is_empty());

    // Single sync entry with zero commits: only Wave 1 get_batch is called.
    let v = view(&wc, None);
    let sync = GitSyncRecord::new(
        FORMAT,
        HeadState::Unborn(b"refs/heads/main".to_vec()),
        vec![],
        vec![],
        vec![],
    )
    .unwrap();
    let sync_id = record_sync(&mut f, op_type::GIT_EXPORT, &v, &sync);

    let recorder = RecordingBatchStore::new(f.repo.store());
    let mapping = load_read_only_with_store(&f.repo, &recorder, &f.idx).unwrap();
    assert_eq!(mapping.sync_point(), Some(&sync));
    assert!(recorder.single_gets().is_empty());
    assert_eq!(recorder.batches(), vec![vec![sync_id]]);
}

#[test]
fn replay_propagates_validation_failures_without_invoking_subsequent_callbacks() {
    // 1. Wave 3 failure: commit origin disagrees with GIT_EXPORT.
    let mut f = fixture();
    let wc = init(&mut f);
    let rev1 = revision(&f.repo, ChangeId([31; 16]), None, b"rev1");
    let v = view(&wc, None);

    let (git1, bad_rec) =
        store_commit_with_meta(&f, &rev1, None, None, "wrong origin", Origin::Observed);
    let sync = GitSyncRecord::new(
        FORMAT,
        HeadState::Detached(git1),
        vec![],
        vec![bad_rec],
        vec![],
    )
    .unwrap();
    let _ = record_sync(&mut f, op_type::GIT_EXPORT, &v, &sync);

    let recorder = RecordingBatchStore::new(f.repo.store());
    let callbacks = Cell::new(0usize);
    let err = load_single_pass_with_store(
        &f.repo,
        &recorder,
        &f.idx,
        |_, _, _| {
            callbacks.set(callbacks.get().saturating_add(1));
            Ok(())
        },
        |_, _, _| {
            callbacks.set(callbacks.get().saturating_add(1));
            Ok(())
        },
    )
    .unwrap_err();

    assert!(
        matches!(err, CliError::GitData(_)),
        "expected CliError::GitData, got {err:?}"
    );
    assert_eq!(callbacks.get(), 0);
    assert!(recorder.single_gets().is_empty());
    assert_eq!(recorder.batches().len(), 3);

    // 2. Wave 2 failure: GIT_EXPORT lists created revisions (short-circuits before Wave 3).
    let mut f2 = fixture();
    let wc2 = init(&mut f2);
    let rev2 = revision(&f2.repo, ChangeId([32; 16]), None, b"rev2");
    let v2 = view(&wc2, None);
    let (git2, rec2) = store_commit_with_meta(
        &f2,
        &rev2,
        None,
        Some(ChangeId([32; 16])),
        "export with revisions",
        Origin::Exported,
    );
    let bad_sync = GitSyncRecord::new(
        FORMAT,
        HeadState::Detached(git2),
        vec![],
        vec![rec2],
        vec![rev2],
    )
    .unwrap();
    let _ = record_sync(&mut f2, op_type::GIT_EXPORT, &v2, &bad_sync);

    let recorder2 = RecordingBatchStore::new(f2.repo.store());
    let callbacks2 = Cell::new(0usize);
    let err2 = load_single_pass_with_store(
        &f2.repo,
        &recorder2,
        &f2.idx,
        |_, _, _| {
            callbacks2.set(callbacks2.get().saturating_add(1));
            Ok(())
        },
        |_, _, _| {
            callbacks2.set(callbacks2.get().saturating_add(1));
            Ok(())
        },
    )
    .unwrap_err();

    assert!(
        matches!(err2, CliError::GitData(_)),
        "expected CliError::GitData, got {err2:?}"
    );
    assert_eq!(callbacks2.get(), 0);
    assert!(recorder2.single_gets().is_empty());
    // Validation fails in Wave 2 before Wave 3 fetches Change objects.
    assert_eq!(recorder2.batches().len(), 2);
}
