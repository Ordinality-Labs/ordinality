use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use pqvcs_cli_core::ops::PendingOp;
use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, EntryKind};
use pqvcs_kernel::object::FileManifest;
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::super::{
    compute_upfront_plan, execute_transaction, repo_and_wc_same_dev, CheckoutTx, PreStagedWrites,
    PrecomputedPlan, UpfrontPlan,
};
use super::{pre_stage_writes_linux, pre_stage_writes_linux_with_store};
use crate::wc::checkout::dir_cache::{checkout_probe, configured_dir_fd_cache_cap};
use crate::wc::checkout::plan::Plan;
use crate::wc::checkout::staging::PreparedWrite;
use crate::wc::checkout::sync::{
    syncfs_hook as wc_syncfs_hook, syncfs_wave_max_dirs, SYNCFS_WAVE_MAX_FILES,
};
use crate::wc::checkout::tests::{current_flat, tree_of, with};
use crate::wc::checkout::Staged;
use crate::wc::state::{Entry, WcState};
use crate::wc::test_support::{
    blob, current_tree, file, read, root, setup, snap_changed as snap, write,
};

fn symlink_entry(f: &pqvcs_cli_core::ops::test_support::Fixture, target: &[u8]) -> Entry {
    Entry {
        kind: EntryKind::Symlink,
        target: blob(f, target),
    }
}

fn upfront_with_writes(
    writes: Vec<(Vec<u8>, Entry)>,
    verified_dir_devs: HashMap<Vec<u8>, u64>,
) -> UpfrontPlan {
    UpfrontPlan {
        planned_dirs: BTreeSet::new(),
        precomputed: PrecomputedPlan {
            plan: Plan::default(),
            prior_unmat: BTreeSet::new(),
            from_empty: false,
            removals: Vec::new(),
            writes,
        },
        verified_dir_devs,
    }
}

#[test]
fn leading_symlink_does_not_block_prestaging_later_regular_files() {
    let f = setup();
    fs::create_dir_all(root(&f).join("existing")).unwrap();
    let repo_dev = fs::symlink_metadata(root(&f)).unwrap().dev();

    let writes = vec![
        (b"0_link".to_vec(), symlink_entry(&f, b"z_root.txt")),
        (b"z_root.txt".to_vec(), file(&f, b"root-content\n")),
        (b"existing/file.txt".to_vec(), file(&f, b"nested-content\n")),
    ];
    let verified_dir_devs = HashMap::from([(b"existing".to_vec(), repo_dev)]);
    let upfront = upfront_with_writes(writes, verified_dir_devs);
    let mut out = PreStagedWrites::default();

    pre_stage_writes_linux(&f.repo, &upfront, None, "nonce-sym", repo_dev, &mut out).unwrap();

    assert!(
        out.remove(b"0_link").is_none(),
        "symlink entry itself must not be pre-staged"
    );
    assert!(
        out.remove(b"z_root.txt").is_some(),
        "regular file after leading symlink must still be pre-staged"
    );
    assert!(
        out.remove(b"existing/file.txt").is_some(),
        "nested regular file after leading symlink must still be pre-staged"
    );
    assert!(out.is_empty());
}

#[test]
fn leading_missing_parent_does_not_block_prestaging_later_regular_files() {
    let f = setup();
    fs::create_dir_all(root(&f).join("existing")).unwrap();
    let repo_dev = fs::symlink_metadata(root(&f)).unwrap().dev();

    let writes = vec![
        (b"a_missing/new.txt".to_vec(), file(&f, b"missing-parent\n")),
        (b"existing/ok.txt".to_vec(), file(&f, b"existing-parent\n")),
    ];
    let verified_dir_devs = HashMap::from([(b"existing".to_vec(), repo_dev)]);
    let upfront = upfront_with_writes(writes, verified_dir_devs);
    let mut out = PreStagedWrites::default();

    pre_stage_writes_linux(&f.repo, &upfront, None, "nonce-miss", repo_dev, &mut out).unwrap();

    assert!(
        out.remove(b"a_missing/new.txt").is_none(),
        "write in missing parent directory must not be pre-staged"
    );
    assert!(
        out.remove(b"existing/ok.txt").is_some(),
        "write in existing directory after missing-parent write must still be pre-staged"
    );
    assert!(out.is_empty());
}

#[test]
fn leading_cross_device_parent_does_not_block_prestaging_later_regular_files() {
    let f = setup();
    fs::create_dir_all(root(&f).join("a_other_dev")).unwrap();
    fs::create_dir_all(root(&f).join("b_same_dev")).unwrap();
    let repo_dev = fs::symlink_metadata(root(&f)).unwrap().dev();

    let writes = vec![
        (b"a_other_dev/x.txt".to_vec(), file(&f, b"other-dev\n")),
        (b"b_same_dev/y.txt".to_vec(), file(&f, b"same-dev\n")),
    ];
    let verified_dir_devs = HashMap::from([
        (b"a_other_dev".to_vec(), repo_dev.wrapping_add(1)),
        (b"b_same_dev".to_vec(), repo_dev),
    ]);
    let upfront = upfront_with_writes(writes, verified_dir_devs);
    let mut out = PreStagedWrites::default();

    pre_stage_writes_linux(&f.repo, &upfront, None, "nonce-xdev", repo_dev, &mut out).unwrap();

    assert!(
        out.remove(b"a_other_dev/x.txt").is_none(),
        "write on cross-device parent must not be pre-staged"
    );
    assert!(
        out.remove(b"b_same_dev/y.txt").is_some(),
        "write on same-device parent after cross-device parent must still be pre-staged"
    );
    assert!(out.is_empty());
}

#[test]
fn descendants_of_skipped_writes_stay_unstaged_while_unrelated_writes_prestage() {
    let f = setup();
    fs::create_dir_all(root(&f).join("a")).unwrap();
    fs::create_dir_all(root(&f).join("b")).unwrap();
    let repo_dev = fs::symlink_metadata(root(&f)).unwrap().dev();

    // `a` is a skipped symlink write; `a/child.txt` is its descendant and must
    // trigger `ancestor_conflict` even though `a` exists on disk as a real dir.
    // `b/ok.txt` is unrelated and must still pre-stage.
    let writes = vec![
        (b"a".to_vec(), symlink_entry(&f, b"target")),
        (b"a/child.txt".to_vec(), file(&f, b"descendant\n")),
        (b"b/ok.txt".to_vec(), file(&f, b"unrelated\n")),
    ];
    let verified_dir_devs = HashMap::from([(b"a".to_vec(), repo_dev), (b"b".to_vec(), repo_dev)]);
    let upfront = upfront_with_writes(writes, verified_dir_devs);
    let mut out = PreStagedWrites::default();

    pre_stage_writes_linux(&f.repo, &upfront, None, "nonce-anc", repo_dev, &mut out).unwrap();

    assert!(out.remove(b"a").is_none());
    assert!(
        out.remove(b"a/child.txt").is_none(),
        "descendant of skipped write must trigger ancestor_conflict and remain un-staged"
    );
    assert!(
        out.remove(b"b/ok.txt").is_some(),
        "unrelated regular file must still be pre-staged"
    );
    assert!(out.is_empty());
}

#[test]
fn coalesced_transaction_commits_prestaged_writes_around_leading_symlink_and_new_dir() {
    let mut f = setup();
    write(&f, "existing/keep.txt", b"keep");
    assert!(snap(&mut f));

    let from = current_tree(&f);
    let wc_state = WcState::load(&f.repo).unwrap();
    let repo_dev = repo_and_wc_same_dev(&f.repo).expect("repo and wc share a device");

    let mut map = current_flat(&f);
    // Leading depth-0 symlink (sorts before z_root.txt and depth-1 files).
    map = with(map, "0_link", Some(symlink_entry(&f, b"z_root.txt")));
    // Eligible depth-0 regular file after the symlink.
    map = with(map, "z_root.txt", Some(file(&f, b"root-v2")));
    // Unstaged depth-1 file in a brand-new directory (sorts before `existing/*`).
    map = with(map, "a_newdir/created.txt", Some(file(&f, b"in-new-dir")));
    // Several eligible depth-1 regular files in an already-existing directory
    // (enough to trigger write_entries_syncfs if they fell back to ctx.write_entries).
    for i in 0..8usize {
        let path = format!("existing/f{i}.txt");
        let body = format!("body-{i}");
        map = with(map, &path, Some(file(&f, body.as_bytes())));
    }
    let to = tree_of(&f, &map);

    // First verify pre_stage_writes_linux itself pre-stages all eligible files
    // despite the leading symlink and missing-parent entry.
    let (upfront, _, blobs) =
        compute_upfront_plan(&f.repo, f.repo.store(), &from, &to, &wc_state, None).unwrap();
    let mut staged = PreStagedWrites::default();
    pre_stage_writes_linux(
        &f.repo,
        &upfront,
        Some(&blobs),
        "nonce-plan",
        repo_dev,
        &mut staged,
    )
    .unwrap();
    assert!(staged.remove(b"0_link").is_none());
    assert!(staged.remove(b"a_newdir/created.txt").is_none());
    staged
        .remove(b"z_root.txt")
        .expect("z_root.txt should be pre-staged")
        .cleanup();
    for i in 0..8usize {
        let path = format!("existing/f{i}.txt");
        staged
            .remove(path.as_bytes())
            .unwrap_or_else(|| panic!("expected {path} to be pre-staged"))
            .cleanup();
    }
    assert!(staged.is_empty());
    drop(staged);

    // Now run the full coalesced transaction end-to-end.
    let batch = f.repo.store().batch();
    let view_id = f.idx.current_view().unwrap().clone();
    let view = pqvcs_cli_core::helpers::load_view(f.repo.store(), &view_id).unwrap();
    let prev_wc = f.repo.workspace_working_copy(&view).unwrap().clone();
    let new_change = Change {
        id: ChangeId::random().unwrap(),
        parents: vec![prev_wc],
        predecessors: Vec::new(),
        tree: to.clone(),
        description: Vec::new(),
        time: SystemClock.now(),
    };
    let rev_id = batch.put(&new_change.encode().unwrap()).unwrap();
    let next_view = view
        .with_workspace_revision(f.repo.workspace_name().as_bytes(), rev_id.clone())
        .unwrap();
    batch.put(&next_view.encode().unwrap()).unwrap();

    wc_syncfs_hook::reset();
    execute_transaction(
        &f.repo,
        &mut f.idx,
        &f.device,
        CheckoutTx {
            from: &from,
            to: &to,
            ops: &[PendingOp {
                op_type: op_type::SWITCH,
                view: &next_view,
                created: std::slice::from_ref(&rev_id),
                second_input: None,
            }],
            batch: Some(batch),
            wc_state: None,
            cached_trees: None,
            head_transition: None,
            skip_checkout: false,
        },
    )
    .unwrap();

    // Only Barrier 3 (`finalize_coalesced`) should invoke wc `syncfs_dir`;
    // the 9 pre-staged regular files must NOT fall back into a `write_entries_syncfs` wave.
    assert_eq!(
        wc_syncfs_hook::take_count(),
        1,
        "pre-staged writes must commit without triggering an extra write_entries_syncfs barrier"
    );

    assert_eq!(
        fs::read_link(root(&f).join("0_link")).unwrap(),
        std::path::PathBuf::from("z_root.txt")
    );
    assert_eq!(read(&f, "z_root.txt").unwrap(), b"root-v2");
    assert_eq!(read(&f, "a_newdir/created.txt").unwrap(), b"in-new-dir");
    for i in 0..8usize {
        let path = format!("existing/f{i}.txt");
        let expected = format!("body-{i}");
        assert_eq!(read(&f, &path).unwrap(), expected.as_bytes());
    }
}

struct DirFdCapGuard;

impl DirFdCapGuard {
    fn set(cap: usize) -> Self {
        checkout_probe::set_dir_fd_cache_cap(Some(cap));
        Self
    }
}

impl Drop for DirFdCapGuard {
    fn drop(&mut self) {
        checkout_probe::set_dir_fd_cache_cap(None);
    }
}

struct CountingStore<'a> {
    inner: &'a dyn ObjectStore,
    get_ids: Mutex<Vec<ObjectId>>,
    get_batch_calls: AtomicUsize,
    get_batch_ids: Mutex<Vec<ObjectId>>,
}

impl<'a> CountingStore<'a> {
    fn new(inner: &'a dyn ObjectStore) -> Self {
        Self {
            inner,
            get_ids: Mutex::new(Vec::new()),
            get_batch_calls: AtomicUsize::new(0),
            get_batch_ids: Mutex::new(Vec::new()),
        }
    }
}

impl ObjectStore for CountingStore<'_> {
    fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
        self.inner.put(encoded)
    }

    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
        self.get_ids.lock().unwrap().push(id.clone());
        self.inner.get(id)
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        self.inner.contains(id)
    }

    fn get_batch(&self, ids: &[&ObjectId]) -> Result<Vec<Vec<u8>>, KernelError> {
        self.get_batch_calls.fetch_add(1, Ordering::Relaxed);
        self.get_batch_ids
            .lock()
            .unwrap()
            .extend(ids.iter().map(|id| (*id).clone()));
        self.inner.get_batch(ids)
    }
}

fn commit_switch_tx(
    f: &mut pqvcs_cli_core::ops::test_support::Fixture,
    from: &ObjectId,
    to: &ObjectId,
) {
    let batch = f.repo.store().batch();
    let view_id = f.idx.current_view().unwrap().clone();
    let view = pqvcs_cli_core::helpers::load_view(f.repo.store(), &view_id).unwrap();
    let prev_wc = f.repo.workspace_working_copy(&view).unwrap().clone();
    let new_change = Change {
        id: ChangeId::random().unwrap(),
        parents: vec![prev_wc],
        predecessors: Vec::new(),
        tree: to.clone(),
        description: Vec::new(),
        time: SystemClock.now(),
    };
    let rev_id = batch.put(&new_change.encode().unwrap()).unwrap();
    let next_view = view
        .with_workspace_revision(f.repo.workspace_name().as_bytes(), rev_id.clone())
        .unwrap();
    batch.put(&next_view.encode().unwrap()).unwrap();

    execute_transaction(
        &f.repo,
        &mut f.idx,
        &f.device,
        CheckoutTx {
            from,
            to,
            ops: &[PendingOp {
                op_type: op_type::SWITCH,
                view: &next_view,
                created: std::slice::from_ref(&rev_id),
                second_input: None,
            }],
            batch: Some(batch),
            wc_state: None,
            cached_trees: None,
            head_transition: None,
            skip_checkout: false,
        },
    )
    .unwrap();
}

#[test]
fn bounded_first_wave_prestages_up_to_syncfs_wave_max_files_and_commits_full_tree() {
    let mut f = setup();
    write(&f, "bulk/keep.txt", b"keep");
    assert!(snap(&mut f));

    let from = current_tree(&f);
    let wc_state = WcState::load(&f.repo).unwrap();
    let repo_dev = repo_and_wc_same_dev(&f.repo).expect("repo and wc share a device");

    let total_writes = SYNCFS_WAVE_MAX_FILES.saturating_add(6);
    let mut map = current_flat(&f);
    for i in 0..total_writes {
        let path = format!("bulk/f{i:04}.txt");
        let body = format!("payload-{i:04}\n");
        map = with(map, &path, Some(file(&f, body.as_bytes())));
    }
    let to = tree_of(&f, &map);

    // Direct pre-staging must stage exactly SYNCFS_WAVE_MAX_FILES entries
    // rather than bailing out early when writes.len() > SYNCFS_WAVE_MAX_FILES.
    let (upfront, _, blobs) =
        compute_upfront_plan(&f.repo, f.repo.store(), &from, &to, &wc_state, None).unwrap();
    let mut staged = PreStagedWrites::default();
    let dir_cache = pre_stage_writes_linux(
        &f.repo,
        &upfront,
        Some(&blobs),
        "nonce-wave",
        repo_dev,
        &mut staged,
    )
    .unwrap();
    assert!(dir_cache.is_some());
    assert_eq!(
        staged.len(),
        SYNCFS_WAVE_MAX_FILES,
        "pre_stage_writes_linux must stage up to SYNCFS_WAVE_MAX_FILES when writes exceed the wave cap"
    );
    drop(staged);

    // Full coalesced transaction commits the 1,024 pre-staged files without an
    // extra write_entries_syncfs barrier and falls back cleanly for the 6 left.
    wc_syncfs_hook::reset();
    commit_switch_tx(&mut f, &from, &to);
    assert_eq!(
        wc_syncfs_hook::take_count(),
        1,
        "only Barrier 3 should invoke syncfs_dir when the first 1,024 writes pre-stage and 6 remain"
    );

    for i in [
        0,
        511,
        SYNCFS_WAVE_MAX_FILES - 1,
        SYNCFS_WAVE_MAX_FILES,
        total_writes - 1,
    ] {
        let path = format!("bulk/f{i:04}.txt");
        let expected = format!("payload-{i:04}\n");
        assert_eq!(read(&f, &path).unwrap(), expected.as_bytes());
    }
}

#[test]
fn over_128_dirs_reuses_prestaged_dir_fd_cache_with_zero_evictions_and_no_reopens() {
    let dir_count = 160usize;
    assert!(
        syncfs_wave_max_dirs(configured_dir_fd_cache_cap()) >= dir_count,
        "configured DirFdCache cap must accommodate >128 directories in a single wave"
    );

    let mut f = setup();
    for i in 0..dir_count {
        let path = format!("d{i:03}/file.txt");
        write(&f, &path, b"v1\n");
    }
    assert!(snap(&mut f));

    let from = current_tree(&f);
    let mut map = current_flat(&f);
    for i in 0..dir_count {
        let path = format!("d{i:03}/file.txt");
        let body = format!("v2-{i:03}\n");
        map = with(map, &path, Some(file(&f, body.as_bytes())));
    }
    let to = tree_of(&f, &map);

    checkout_probe::reset();
    wc_syncfs_hook::reset();
    commit_switch_tx(&mut f, &from, &to);
    let counts = checkout_probe::counts();

    assert_eq!(
        counts.dir_fd_evictions, 0,
        "pre-staging and committing {dir_count} (>128) directories must incur zero LRU evictions"
    );
    assert_eq!(
        counts.ancestor_lookups, dir_count as u64,
        "Ctx must reuse pre-staged directory FDs across Barrier 2 without reopening any parent dir"
    );
    assert_eq!(
        wc_syncfs_hook::take_count(),
        1,
        "all {dir_count} writes must coalesce into Barrier 2 and finish with Barrier 3"
    );

    for i in [0, 64, 128, dir_count - 1] {
        let path = format!("d{i:03}/file.txt");
        let expected = format!("v2-{i:03}\n");
        assert_eq!(read(&f, &path).unwrap(), expected.as_bytes());
    }
}

#[test]
fn single_pass_parent_resolution_and_get_batch_prefetch_with_chunked_fallback() {
    let f = setup();
    fs::create_dir_all(root(&f).join("dir_a")).unwrap();
    fs::create_dir_all(root(&f).join("dir_b")).unwrap();
    let repo_dev = fs::symlink_metadata(root(&f)).unwrap().dev();

    let single_1 = file(&f, b"single-one\n");
    let single_2 = file(&f, b"single-two\n");
    let single_3 = file(&f, b"single-three\n");
    let single_4 = file(&f, b"single-four\n");

    // Build a multi-chunk file (>= CHUNK_THRESHOLD) so its target is a FileManifest rather than a Blob.
    let chunked_len = usize::try_from(pqvcs_kernel::chunk::CHUNK_THRESHOLD)
        .unwrap()
        .saturating_add(4096);
    let chunked_bytes: Vec<u8> = (0..chunked_len)
        .map(|i| u8::try_from(i % 251).unwrap_or(0))
        .collect();
    let chunked_id = store_file(
        f.repo.store(),
        f.repo.config().hash,
        &chunked_bytes,
        &ChunkerParams::default(),
    )
    .unwrap();
    let chunked_entry = Entry {
        kind: EntryKind::File,
        target: chunked_id.clone(),
    };

    let writes = vec![
        (b"dir_a/f1.txt".to_vec(), single_1.clone()),
        (b"dir_a/f2.txt".to_vec(), single_2.clone()),
        (b"dir_b/f3.txt".to_vec(), single_3.clone()),
        (b"dir_b/f4.txt".to_vec(), single_4.clone()),
        (b"dir_b/chunked.bin".to_vec(), chunked_entry),
    ];
    let verified_dir_devs =
        HashMap::from([(b"dir_a".to_vec(), repo_dev), (b"dir_b".to_vec(), repo_dev)]);
    let upfront = upfront_with_writes(writes, verified_dir_devs);
    let counting = CountingStore::new(f.repo.store());
    let mut out = PreStagedWrites::default();

    let dir_cache = pre_stage_writes_linux_with_store(
        &f.repo,
        &counting,
        &upfront,
        None,
        "nonce-batch",
        repo_dev,
        &mut out,
    )
    .unwrap()
    .expect("non-empty writes must return a DirFdCache");

    // Each eligible entry resolves its parent directory exactly once (single pass).
    assert_eq!(
        dir_cache.resolve_calls(),
        5,
        "each eligible entry must resolve its parent directory once rather than twice"
    );

    // All 5 uncached targets must be prefetched in one get_batch call; single-blob
    // entries must decode directly from the batch without extra store.get calls.
    let batch_calls = counting.get_batch_calls.load(Ordering::Relaxed);
    assert!(
        batch_calls >= 1,
        "uncached blobs must be prefetched via ObjectStore::get_batch"
    );
    let batch_ids = counting.get_batch_ids.lock().unwrap().clone();
    for id in [
        &single_1.target,
        &single_2.target,
        &single_3.target,
        &single_4.target,
        &chunked_id,
    ] {
        assert!(
            batch_ids.contains(id),
            "expected {id} to be requested via ObjectStore::get_batch"
        );
    }

    let get_ids = counting.get_ids.lock().unwrap().clone();
    for id in [
        &single_1.target,
        &single_2.target,
        &single_3.target,
        &single_4.target,
        &chunked_id,
    ] {
        assert!(
            !get_ids.contains(id),
            "prefetched target {id} must stream directly from get_batch without store.get"
        );
    }

    // Verify all 5 staged temp files contain the exact expected bytes (including chunked).
    let expected: [(&[u8], &[u8]); 5] = [
        (b"dir_a/f1.txt", b"single-one\n"),
        (b"dir_a/f2.txt", b"single-two\n"),
        (b"dir_b/f3.txt", b"single-three\n"),
        (b"dir_b/f4.txt", b"single-four\n"),
        (b"dir_b/chunked.bin", &chunked_bytes),
    ];
    for (path, want) in expected {
        let mut prepared = out.remove(path).expect("expected entry to be pre-staged");
        let PreparedWrite::Staged {
            staged: Staged::Temp { ref temp, .. },
            ..
        } = prepared
        else {
            panic!("expected Staged::Temp");
        };
        assert_eq!(fs::read(temp).unwrap(), want);
        prepared.cleanup();
    }
    assert!(out.is_empty());
}

#[test]
fn wave_max_dirs_limit_breaks_cleanly_without_evictions() {
    let _cap_guard = DirFdCapGuard::set(16);
    let max_dirs = syncfs_wave_max_dirs(16);
    assert_eq!(max_dirs, 12);

    let f = setup();
    let repo_dev = fs::symlink_metadata(root(&f)).unwrap().dev();
    let mut writes = Vec::new();
    let mut verified_dir_devs = HashMap::new();
    for i in 0..20usize {
        let dir = format!("d{i:02}");
        fs::create_dir_all(root(&f).join(&dir)).unwrap();
        verified_dir_devs.insert(dir.as_bytes().to_vec(), repo_dev);
        let path = format!("{dir}/f.txt");
        let body = format!("body-{i:02}");
        writes.push((path.into_bytes(), file(&f, body.as_bytes())));
    }

    let upfront = upfront_with_writes(writes, verified_dir_devs);
    let mut out = PreStagedWrites::default();
    checkout_probe::reset();
    let dir_cache =
        pre_stage_writes_linux(&f.repo, &upfront, None, "nonce-dirs", repo_dev, &mut out)
            .unwrap()
            .expect("non-empty writes must return a DirFdCache");

    assert_eq!(dir_cache.cap(), 16);
    assert_eq!(
        out.len(),
        max_dirs,
        "pre-staging must break cleanly at syncfs_wave_max_dirs(dir_cache.cap())"
    );
    assert_eq!(
        checkout_probe::counts().dir_fd_evictions,
        0,
        "respecting syncfs_wave_max_dirs must avoid intra-wave LRU evictions"
    );
}

struct WaveLimitsGuard;

impl WaveLimitsGuard {
    fn set(max_bytes: usize, max_files: usize) -> Self {
        wc_syncfs_hook::set_wave_limits(Some((max_bytes, max_files)));
        Self
    }
}

impl Drop for WaveLimitsGuard {
    fn drop(&mut self) {
        wc_syncfs_hook::set_wave_limits(None);
    }
}

#[test]
fn chunked_file_exceeding_wave_budget_reads_zero_chunks() {
    let f = setup();
    fs::create_dir_all(root(&f).join("dir")).unwrap();
    let repo_dev = fs::symlink_metadata(root(&f)).unwrap().dev();

    let small_entry = file(&f, b"small-prefix-16!");
    let chunked_len = usize::try_from(pqvcs_kernel::chunk::CHUNK_THRESHOLD)
        .unwrap()
        .saturating_add(4096);
    let chunked_bytes: Vec<u8> = (0..chunked_len)
        .map(|i| u8::try_from(i % 251).unwrap_or(0))
        .collect();
    let chunked_id = store_file(
        f.repo.store(),
        f.repo.config().hash,
        &chunked_bytes,
        &ChunkerParams::default(),
    )
    .unwrap();
    let manifest = FileManifest::decode(&f.repo.store().get(&chunked_id).unwrap()).unwrap();
    assert!(
        manifest.chunks.len() >= 2,
        "expected multi-chunk FileManifest"
    );

    let chunked_entry = Entry {
        kind: EntryKind::File,
        target: chunked_id.clone(),
    };
    let writes = vec![
        (b"dir/0_small.txt".to_vec(), small_entry),
        (b"dir/1_big.bin".to_vec(), chunked_entry),
    ];
    let verified_dir_devs = HashMap::from([(b"dir".to_vec(), repo_dev)]);
    let upfront = upfront_with_writes(writes, verified_dir_devs);
    let counting = CountingStore::new(f.repo.store());
    let mut out = PreStagedWrites::default();

    // Set wave budget so small.txt fits, but big.bin exceeds remaining max_bytes.
    let _wave_guard = WaveLimitsGuard::set(chunked_len, SYNCFS_WAVE_MAX_FILES);
    pre_stage_writes_linux_with_store(
        &f.repo,
        &counting,
        &upfront,
        None,
        "nonce-budget",
        repo_dev,
        &mut out,
    )
    .unwrap();

    assert!(
        out.remove(b"dir/0_small.txt").is_some(),
        "small file within budget must be pre-staged"
    );
    assert!(
        out.remove(b"dir/1_big.bin").is_none(),
        "chunked file exceeding remaining wave budget must defer to Step 4"
    );
    assert!(out.is_empty());

    // Only the pre-staged small file's temp file should have been created.
    let remaining_entries: Vec<_> = fs::read_dir(root(&f).join("dir"))
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(
        remaining_entries.len(),
        1,
        "over-budget chunked file must not open a temp file: {remaining_entries:?}"
    );

    let get_ids = counting.get_ids.lock().unwrap().clone();
    let batch_ids = counting.get_batch_ids.lock().unwrap().clone();
    assert!(
        batch_ids.contains(&chunked_id),
        "manifest must be prefetched via get_batch"
    );
    assert!(
        !get_ids.contains(&chunked_id),
        "prefetched manifest length must be inspected without store.get"
    );
    for (chunk_id, _) in &manifest.chunks {
        assert!(
            !get_ids.contains(chunk_id) && !batch_ids.contains(chunk_id),
            "over-budget chunked file must read zero chunks, but fetched {chunk_id}"
        );
    }
}
