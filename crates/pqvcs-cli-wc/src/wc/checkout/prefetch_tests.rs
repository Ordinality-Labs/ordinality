use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::EntryKind;
use pqvcs_kernel::object::FileManifest;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

#[cfg(target_os = "linux")]
use super::sync::WRITE_BATCH_SIZE;
use super::{Action, Ctx, Entry, TreeCache, WcState};
use crate::wc::test_support::{assert_no_temp_files, blob, current_tree, file, read, root, setup};

#[derive(Clone, Copy)]
enum BatchFault {
    None,
    Error,
    ShortLen,
}

struct CountingStore<'a> {
    inner: &'a dyn ObjectStore,
    get_ids: Mutex<Vec<ObjectId>>,
    get_batch_calls: AtomicUsize,
    get_batch_batches: Mutex<Vec<Vec<ObjectId>>>,
    batch_fault: BatchFault,
}

impl<'a> CountingStore<'a> {
    fn new(inner: &'a dyn ObjectStore) -> Self {
        Self {
            inner,
            get_ids: Mutex::new(Vec::new()),
            get_batch_calls: AtomicUsize::new(0),
            get_batch_batches: Mutex::new(Vec::new()),
            batch_fault: BatchFault::None,
        }
    }

    fn with_fault(inner: &'a dyn ObjectStore, batch_fault: BatchFault) -> Self {
        Self {
            batch_fault,
            ..Self::new(inner)
        }
    }

    fn get_ids(&self) -> Vec<ObjectId> {
        self.get_ids.lock().unwrap().clone()
    }

    fn get_batch_calls(&self) -> usize {
        self.get_batch_calls.load(Ordering::Relaxed)
    }

    #[cfg(target_os = "linux")]
    fn get_batch_batches(&self) -> Vec<Vec<ObjectId>> {
        self.get_batch_batches.lock().unwrap().clone()
    }

    fn all_batch_ids(&self) -> Vec<ObjectId> {
        self.get_batch_batches
            .lock()
            .unwrap()
            .iter()
            .flatten()
            .cloned()
            .collect()
    }

    fn reset_counts(&self) {
        self.get_ids.lock().unwrap().clear();
        self.get_batch_calls.store(0, Ordering::Relaxed);
        self.get_batch_batches.lock().unwrap().clear();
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
        self.get_batch_batches
            .lock()
            .unwrap()
            .push(ids.iter().map(|id| (*id).clone()).collect());
        match self.batch_fault {
            BatchFault::None => self.inner.get_batch(ids),
            BatchFault::Error => Err(KernelError::InvalidParams("injected get_batch failure")),
            BatchFault::ShortLen => Ok(Vec::new()),
        }
    }
}

#[test]
fn write_batch_fallback_prefetches_eligible_uncached_entries_via_get_batch() {
    let mut f = setup();
    let from = current_tree(&f);
    let parent = f.idx.ops()[0].output_view.clone();

    let file_a = file(&f, b"alpha-content");
    let file_b = file(&f, b"beta-content");
    let exec_c = Entry {
        kind: EntryKind::Executable,
        target: blob(&f, b"#!/bin/sh\necho hi\n"),
    };
    let sym_d = Entry {
        kind: EntryKind::Symlink,
        target: blob(&f, b"alpha.txt"),
    };
    let cached_e = file(&f, b"already-in-tree-cache");
    let left_f = file(&f, b"left-action-content");
    let absent_g = file(&f, b"absent-action-content");
    let submod_h = Entry {
        kind: EntryKind::Submodule,
        target: blob(&f, b"submod-target"),
    };
    let dir_i = Entry {
        kind: EntryKind::Directory,
        target: blob(&f, b"dir-target"),
    };

    let counting = CountingStore::new(f.repo.store());
    let mut cache = TreeCache::new(&counting);
    // Warm `cached_e` into TreeCache so prefetch must skip it, and load `from`
    // (`to_root`) as `build_precomputed_plan` does in real checkouts so Windows
    // symlink `link_names_dir` classification hits TreeCache instead of doing a
    // cold `store.get(&from)`.
    cache.prefetch_objects(&[&cached_e.target]);
    cache.load(&from).unwrap();
    assert!(cache.get_blob(&cached_e.target).is_some());
    counting.reset_counts();

    let mut ctx = Ctx::new(
        &f.repo,
        &mut f.idx,
        &f.device,
        WcState::default(),
        parent,
        &from,
        &from,
        BTreeSet::new(),
        cache,
        false,
        None,
    )
    .unwrap();
    #[cfg(target_os = "linux")]
    {
        ctx.syncfs_enabled = false;
    }

    let writes = vec![
        (b"alpha.txt".to_vec(), file_a.clone()),
        // Duplicate ObjectId within the same batch must be deduplicated in get_batch.
        (b"alpha_dup.txt".to_vec(), file_a.clone()),
        (b"beta.txt".to_vec(), file_b.clone()),
        (b"run.sh".to_vec(), exec_c.clone()),
        (b"link.txt".to_vec(), sym_d.clone()),
        (b"cached.txt".to_vec(), cached_e.clone()),
        (b"left.txt".to_vec(), left_f.clone()),
        (b"absent.txt".to_vec(), absent_g.clone()),
        (b"submod".to_vec(), submod_h.clone()),
        (b"dir_entry".to_vec(), dir_i.clone()),
    ];
    let actions = HashMap::from([
        (b"alpha.txt".to_vec(), Action::Proceed),
        (b"alpha_dup.txt".to_vec(), Action::Proceed),
        (b"beta.txt".to_vec(), Action::Proceed),
        (b"run.sh".to_vec(), Action::Proceed),
        (b"link.txt".to_vec(), Action::Proceed),
        (b"cached.txt".to_vec(), Action::Proceed),
        (b"left.txt".to_vec(), Action::Left),
        (b"submod".to_vec(), Action::Proceed),
        (b"dir_entry".to_vec(), Action::Proceed),
    ]);

    super::dir_cache::checkout_probe::reset();
    ctx.write_same_depth(&writes, &actions).unwrap();
    assert!(!ctx.link_names_dir(b"link.txt", b"alpha.txt"));
    let probe = super::dir_cache::checkout_probe::counts();
    drop(ctx);

    assert_eq!(
        counting.get_batch_calls(),
        1,
        "expected a single get_batch call for the fallback batch"
    );
    assert!(
        counting.get_ids().is_empty(),
        "expected zero single store.get calls when all misses were prefetched, got {:?}",
        counting.get_ids()
    );
    let batched = counting.all_batch_ids();
    assert_eq!(
        batched.len(),
        4,
        "expected exactly 4 unique uncached eligible targets (alpha, beta, exec, sym), got {batched:?}"
    );
    assert!(batched.contains(&file_a.target));
    assert!(batched.contains(&file_b.target));
    assert!(batched.contains(&exec_c.target));
    assert!(batched.contains(&sym_d.target));
    assert!(!batched.contains(&cached_e.target));
    assert!(!batched.contains(&left_f.target));
    assert!(!batched.contains(&absent_g.target));
    assert!(!batched.contains(&submod_h.target));
    assert!(!batched.contains(&dir_i.target));

    assert_eq!(probe.blob_handoff_hits, 1);
    assert_eq!(probe.blob_handoff_misses, 5);

    assert_no_temp_files(&root(&f));
    assert_eq!(read(&f, "alpha.txt").unwrap(), b"alpha-content");
    assert_eq!(read(&f, "alpha_dup.txt").unwrap(), b"alpha-content");
    assert_eq!(read(&f, "beta.txt").unwrap(), b"beta-content");
    assert_eq!(read(&f, "run.sh").unwrap(), b"#!/bin/sh\necho hi\n");
    assert_eq!(read(&f, "cached.txt").unwrap(), b"already-in-tree-cache");
    assert!(read(&f, "left.txt").is_none());
    assert!(read(&f, "absent.txt").is_none());
}

#[test]
fn write_batch_fallback_stages_chunked_file_manifest_and_symlink_via_get_batch() {
    let mut f = setup();
    let from = current_tree(&f);
    let parent = f.idx.ops()[0].output_view.clone();

    // Build a deterministic >1 MiB payload so `store_file` produces a `FileManifest`.
    let payload: Vec<u8> = (0..(1_536 * 1024usize))
        .map(|i| ((i.wrapping_mul(31) ^ (i >> 7)) & 0xFF) as u8)
        .collect();
    let manifest_id = store_file(
        f.repo.store(),
        f.repo.store().alg(),
        &payload,
        &ChunkerParams::default(),
    )
    .unwrap();
    let encoded_manifest = f.repo.store().get(&manifest_id).unwrap();
    assert!(
        FileManifest::decode(&encoded_manifest).is_ok(),
        "expected >1 MiB payload to store as a FileManifest"
    );

    let chunked_exec = Entry {
        kind: EntryKind::Executable,
        target: manifest_id.clone(),
    };
    let sym = Entry {
        kind: EntryKind::Symlink,
        target: blob(&f, b"chunked.bin"),
    };

    let counting = CountingStore::new(f.repo.store());
    let cache = TreeCache::new(&counting);
    let mut ctx = Ctx::new(
        &f.repo,
        &mut f.idx,
        &f.device,
        WcState::default(),
        parent,
        &from,
        &from,
        BTreeSet::new(),
        cache,
        false,
        None,
    )
    .unwrap();
    #[cfg(target_os = "linux")]
    {
        ctx.syncfs_enabled = false;
    }

    let writes = vec![
        (b"chunked.bin".to_vec(), chunked_exec.clone()),
        (b"chunked.link".to_vec(), sym.clone()),
    ];
    let actions = HashMap::from([
        (b"chunked.bin".to_vec(), Action::Proceed),
        (b"chunked.link".to_vec(), Action::Proceed),
    ]);

    ctx.write_same_depth(&writes, &actions).unwrap();
    drop(ctx);

    let batched = counting.all_batch_ids();
    assert!(
        batched.contains(&manifest_id),
        "expected FileManifest target to be prefetched via get_batch"
    );
    assert!(
        batched.contains(&sym.target),
        "expected symlink target to be prefetched via get_batch"
    );
    let single_gets = counting.get_ids();
    assert!(
        !single_gets.contains(&manifest_id),
        "FileManifest object must not be re-fetched via store.get"
    );
    assert!(
        !single_gets.contains(&sym.target),
        "symlink target object must not be re-fetched via store.get"
    );

    assert_no_temp_files(&root(&f));
    assert_eq!(read(&f, "chunked.bin").unwrap(), payload);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::symlink_metadata(root(&f).join("chunked.bin"))
            .unwrap()
            .permissions()
            .mode();
        assert_ne!(
            mode & 0o111,
            0,
            "expected executable bit preserved on prefetched FileManifest"
        );
        let target = std::fs::read_link(root(&f).join("chunked.link")).unwrap();
        assert_eq!(target, std::path::Path::new("chunked.bin"));
    }
}

#[test]
fn write_batch_fallback_recovers_cleanly_on_get_batch_error_and_short_len() {
    for fault in [BatchFault::Error, BatchFault::ShortLen] {
        let mut f = setup();
        let from = current_tree(&f);
        let parent = f.idx.ops()[0].output_view.clone();

        let file_a = file(&f, b"fallback-a");
        let file_b = file(&f, b"fallback-b");
        let sym_c = Entry {
            kind: EntryKind::Symlink,
            target: blob(&f, b"a.txt"),
        };

        let counting = CountingStore::with_fault(f.repo.store(), fault);
        let cache = TreeCache::new(&counting);
        let mut ctx = Ctx::new(
            &f.repo,
            &mut f.idx,
            &f.device,
            WcState::default(),
            parent,
            &from,
            &from,
            BTreeSet::new(),
            cache,
            false,
            None,
        )
        .unwrap();
        #[cfg(target_os = "linux")]
        {
            ctx.syncfs_enabled = false;
        }

        let writes = vec![
            (b"a.txt".to_vec(), file_a.clone()),
            (b"b.txt".to_vec(), file_b.clone()),
            (b"c.link".to_vec(), sym_c.clone()),
        ];
        let actions = HashMap::from([
            (b"a.txt".to_vec(), Action::Proceed),
            (b"b.txt".to_vec(), Action::Proceed),
            (b"c.link".to_vec(), Action::Proceed),
        ]);

        ctx.write_same_depth(&writes, &actions).unwrap();
        drop(ctx);

        assert_eq!(counting.get_batch_calls(), 1);
        let gets = counting.get_ids();
        assert!(gets.contains(&file_a.target));
        assert!(gets.contains(&file_b.target));
        assert!(gets.contains(&sym_c.target));

        assert_no_temp_files(&root(&f));
        assert_eq!(read(&f, "a.txt").unwrap(), b"fallback-a");
        assert_eq!(read(&f, "b.txt").unwrap(), b"fallback-b");
        #[cfg(unix)]
        {
            let target = std::fs::read_link(root(&f).join("c.link")).unwrap();
            assert_eq!(target, std::path::Path::new("a.txt"));
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn linux_write_entries_syncfs_prefetches_bounded_windows_across_waves_and_drops_between_windows() {
    struct WaveLimitsGuard;
    impl Drop for WaveLimitsGuard {
        fn drop(&mut self) {
            super::sync::syncfs_hook::set_wave_limits(None);
        }
    }

    let mut f = setup();
    let from = current_tree(&f);
    let parent = f.idx.ops()[0].output_view.clone();

    // 110 files with wave cap = 70 splits into:
    // - Wave 1 (70 files): lookahead window 1 (64 entries) + window 2 (6 entries)
    // - Wave 2 (40 files): lookahead window 3 (40 entries)
    // Sharing `shared_entry` at indices 0 (wave 1 win 1), 64 (wave 1 win 2),
    // and 70 (wave 2) proves prefetched buffers are dropped between windows
    // and between waves.
    let shared_entry = file(&f, b"shared-across-windows");
    let mut writes: Vec<(Vec<u8>, Entry)> = Vec::with_capacity(110);
    for i in 0..110usize {
        let entry = if i == 0 || i == WRITE_BATCH_SIZE || i == 70 {
            shared_entry.clone()
        } else {
            file(&f, format!("syncfs-payload-{i:03}").as_bytes())
        };
        writes.push((format!("f_{i:03}.txt").into_bytes(), entry));
    }
    let actions: HashMap<Vec<u8>, Action> = writes
        .iter()
        .map(|(p, _)| (p.clone(), Action::Proceed))
        .collect();

    let counting = CountingStore::new(f.repo.store());
    let cache = TreeCache::new(&counting);
    let mut ctx = Ctx::new(
        &f.repo,
        &mut f.idx,
        &f.device,
        WcState::default(),
        parent,
        &from,
        &from,
        BTreeSet::new(),
        cache,
        false,
        None,
    )
    .unwrap();

    let _guard = WaveLimitsGuard;
    super::sync::syncfs_hook::reset();
    super::sync::syncfs_hook::set_wave_limits(Some((super::sync::SYNCFS_WAVE_MAX_BYTES, 70)));

    ctx.write_entries(&writes, &actions).unwrap();
    let syncfs_calls = super::sync::syncfs_hook::take_count();
    drop(ctx);

    assert_eq!(
        syncfs_calls, 2,
        "expected 2 pre-rename syncfs waves for 110 files with max_files=70"
    );
    assert!(
        counting.get_ids().is_empty(),
        "expected zero single store.get calls across multi-wave syncfs staging, got {:?}",
        counting.get_ids()
    );

    let batches = counting.get_batch_batches();
    assert_eq!(
        batches.len(),
        3,
        "expected 3 bounded get_batch windows (64 + 6 in wave 1, 40 in wave 2), got {} batches",
        batches.len()
    );
    assert_eq!(batches[0].len(), WRITE_BATCH_SIZE);
    assert_eq!(batches[1].len(), 6);
    assert_eq!(batches[2].len(), 40);
    for (idx, batch) in batches.iter().enumerate() {
        assert!(
            batch.len() <= WRITE_BATCH_SIZE,
            "batch {idx} exceeded WRITE_BATCH_SIZE: {}",
            batch.len()
        );
        assert!(
            batch.contains(&shared_entry.target),
            "expected shared ObjectId to be re-fetched in window {idx}, confirming previous window's prefetched map was dropped"
        );
    }

    assert_no_temp_files(&root(&f));
    for i in 0..110usize {
        let expected = if i == 0 || i == WRITE_BATCH_SIZE || i == 70 {
            b"shared-across-windows".to_vec()
        } else {
            format!("syncfs-payload-{i:03}").into_bytes()
        };
        assert_eq!(read(&f, &format!("f_{i:03}.txt")).unwrap(), expected);
    }
}
