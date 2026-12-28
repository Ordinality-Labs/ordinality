use super::tests::{current_flat, tree_of, with};
use super::*;
use crate::wc::test_support::{
    assert_no_temp_files, blob, current_tree, file, read, record_restore, root, setup,
    snap_changed as snap, write,
};

#[test]
fn linux_syncfs_batches_ten_depths_into_two_barriers_without_staged_file_fstat() {
    let mut f = setup();
    let mut map = current_flat(&f);
    let mut paths = Vec::new();
    let mut prefix = String::new();
    // 4 depths x 8 files = 32 writes (>= LINUX_SYNCFS_WRITE_THRESHOLD) across
    // 4 dirty directories (>= LINUX_SYNCFS_DIR_THRESHOLD).
    let depths = super::sync::LINUX_SYNCFS_DIR_THRESHOLD;
    let files_per_depth = super::sync::LINUX_SYNCFS_WRITE_THRESHOLD.div_ceil(depths);
    for d in 1..=depths {
        if !prefix.is_empty() {
            prefix.push('/');
        }
        prefix.push_str(&format!("d{d}"));
        for i in 0..files_per_depth {
            let p = format!("{prefix}/file{d}_{i}.txt");
            map = with(map, &p, Some(file(&f, format!("v1-{p}").as_bytes())));
            paths.push(p);
        }
    }
    let v1 = tree_of(&f, &map);
    let from_init = record_restore(&mut f, &v1);
    checkout(&f.repo, &mut f.idx, &f.device, &from_init, &v1).unwrap();

    // Mutate all files across all depths and restore back to v1.
    for p in &paths {
        write(&f, p, format!("v2-{p}").as_bytes());
    }
    assert!(snap(&mut f));
    let from_v2 = record_restore(&mut f, &v1);

    super::sync::syncfs_hook::reset();
    super::dir_cache::checkout_probe::reset();
    checkout(&f.repo, &mut f.idx, &f.device, &from_v2, &v1).unwrap();
    let calls = super::sync::syncfs_hook::take_count();
    let counts = super::dir_cache::checkout_probe::counts();
    assert_eq!(
        calls, 2,
        "expected 1 pre-rename + 1 post-rename syncfs barrier across {depths} depths, got {calls}"
    );
    assert_eq!(
        counts.staged_file_fstats, 0,
        "expected zero per-file fstat fallbacks in syncfs mode"
    );
    assert_no_temp_files(&root(&f));
    for p in &paths {
        assert_eq!(read(&f, p).unwrap(), format!("v1-{p}").as_bytes());
    }
}

#[test]
fn linux_syncfs_splits_waves_on_byte_cap_and_file_count_cap() {
    struct WaveLimitsGuard;
    impl Drop for WaveLimitsGuard {
        fn drop(&mut self) {
            super::sync::syncfs_hook::set_wave_limits(None);
        }
    }

    // 1. Byte cap: 32 files of 100 bytes each across 4 depths with max_bytes = 1_200
    // should split into 3 pre-rename waves (12 + 12 + 8) + 1 dirty-dir barrier = 4 calls.
    {
        let mut f = setup();
        let mut map = current_flat(&f);
        let mut paths = Vec::new();
        let mut prefix = String::new();
        let depths = super::sync::LINUX_SYNCFS_DIR_THRESHOLD;
        let files_per_depth = super::sync::LINUX_SYNCFS_WRITE_THRESHOLD.div_ceil(depths);
        for d in 1..=depths {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(&format!("b{d}"));
            for i in 0..files_per_depth {
                let idx = paths.len();
                let p = format!("{prefix}/f{d}_{i}.bin");
                map = with(map, &p, Some(file(&f, &[b'a' + (idx % 26) as u8; 100])));
                paths.push(p);
            }
        }
        let to = tree_of(&f, &map);
        let from = record_restore(&mut f, &to);

        let _guard = WaveLimitsGuard;
        super::sync::syncfs_hook::reset();
        super::sync::syncfs_hook::set_wave_limits(Some((
            1_200,
            super::sync::SYNCFS_WAVE_MAX_FILES,
        )));
        checkout(&f.repo, &mut f.idx, &f.device, &from, &to).unwrap();
        let calls = super::sync::syncfs_hook::take_count();
        assert_eq!(
            calls, 4,
            "expected 3 pre-rename waves (byte cap) + 1 dirty-dir barrier, got {calls}"
        );
        assert_no_temp_files(&root(&f));
        for (idx, p) in paths.iter().enumerate() {
            assert_eq!(read(&f, p).unwrap(), vec![b'a' + (idx % 26) as u8; 100]);
        }
    }

    // 2. File-count cap: 32 small files across 4 depths with max_files = 12
    // should split into 3 pre-rename waves (12 + 12 + 8) + 1 dirty-dir barrier = 4 calls.
    {
        let mut f = setup();
        let mut map = current_flat(&f);
        let mut paths = Vec::new();
        let mut prefix = String::new();
        let depths = super::sync::LINUX_SYNCFS_DIR_THRESHOLD;
        let files_per_depth = super::sync::LINUX_SYNCFS_WRITE_THRESHOLD.div_ceil(depths);
        for d in 1..=depths {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(&format!("c{d}"));
            for i in 0..files_per_depth {
                let idx = paths.len();
                let p = format!("{prefix}/f{d}_{i}.txt");
                map = with(map, &p, Some(file(&f, format!("small-{idx}").as_bytes())));
                paths.push(p);
            }
        }
        let to = tree_of(&f, &map);
        let from = record_restore(&mut f, &to);

        let _guard = WaveLimitsGuard;
        super::sync::syncfs_hook::reset();
        super::sync::syncfs_hook::set_wave_limits(Some((super::sync::SYNCFS_WAVE_MAX_BYTES, 12)));
        checkout(&f.repo, &mut f.idx, &f.device, &from, &to).unwrap();
        let calls = super::sync::syncfs_hook::take_count();
        assert_eq!(
            calls, 4,
            "expected 3 pre-rename waves (file-count cap) + 1 dirty-dir barrier, got {calls}"
        );
        assert_no_temp_files(&root(&f));
        for (idx, p) in paths.iter().enumerate() {
            assert_eq!(read(&f, p).unwrap(), format!("small-{idx}").as_bytes());
        }
    }
}

#[test]
fn linux_syncfs_lazy_fallback_temps_syncs_wave_and_switches_remaining_writes() {
    struct WaveLimitsGuard;
    impl Drop for WaveLimitsGuard {
        fn drop(&mut self) {
            super::sync::syncfs_hook::set_wave_limits(None);
        }
    }

    for errno in [
        rustix::io::Errno::NOSYS.raw_os_error(),
        rustix::io::Errno::PERM.raw_os_error(),
    ] {
        let mut f = setup();
        let mut map = current_flat(&f);
        let mut reg_paths = Vec::new();
        // Mix regular files across depths and a dangling symlink in the first wave
        // so lazy fallback_temps syncs all staged regular files, skips real symlinks,
        // and falls back to WRITE_BATCH_SIZE for remaining writes without another syncfs.
        map = with(
            map,
            "dangling_link",
            Some(Entry {
                kind: EntryKind::Symlink,
                target: blob(&f, b"nonexistent-target"),
            }),
        );
        let mut prefix = String::new();
        let depths = 8;
        let files_per_depth = super::sync::LINUX_SYNCFS_WRITE_THRESHOLD.div_ceil(depths);
        for d in 1..=depths {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(&format!("k{d}"));
            for i in 0..files_per_depth {
                let idx = reg_paths.len();
                let p = format!("{prefix}/item{d}_{i}.txt");
                map = with(map, &p, Some(file(&f, format!("payload-{idx}").as_bytes())));
                reg_paths.push(p);
            }
        }
        let to = tree_of(&f, &map);
        let from = record_restore(&mut f, &to);

        let _guard = WaveLimitsGuard;
        super::sync::syncfs_hook::reset();
        super::sync::syncfs_hook::set_wave_limits(Some((super::sync::SYNCFS_WAVE_MAX_BYTES, 8)));
        super::sync::syncfs_hook::fail_on_call_errno(0, errno);
        checkout(&f.repo, &mut f.idx, &f.device, &from, &to).unwrap();
        assert_eq!(
            super::sync::syncfs_hook::take_count(),
            1,
            "syncfs should be disabled after errno {errno}"
        );
        assert_no_temp_files(&root(&f));
        assert_eq!(
            fs::read_link(root(&f).join("dangling_link")).unwrap(),
            PathBuf::from("nonexistent-target")
        );
        for (idx, p) in reg_paths.iter().enumerate() {
            assert_eq!(read(&f, p).unwrap(), format!("payload-{idx}").as_bytes());
        }
    }
}

#[test]
fn linux_syncfs_multi_device_barriers_without_per_file_fstat() {
    let mut f = setup();
    let wc_root = root(&f);
    fs::create_dir_all(wc_root.join("dev_a")).unwrap();
    fs::create_dir_all(wc_root.join("dev_b/sub")).unwrap();

    let per_dev = super::sync::LINUX_SYNCFS_WRITE_THRESHOLD.div_ceil(2);
    let mut writes = Vec::with_capacity(per_dev * 2);
    for i in 0..per_dev {
        writes.push((
            format!("dev_a/f{i:02}.txt").into_bytes(),
            file(&f, format!("alpha-{i}").as_bytes()),
        ));
    }
    for i in 0..per_dev {
        writes.push((
            format!("dev_b/sub/g{i:02}.txt").into_bytes(),
            file(&f, format!("beta-{i}").as_bytes()),
        ));
    }
    let from = current_tree(&f);
    let parent = f.idx.ops()[0].output_view.clone();
    let cache = TreeCache::new(f.repo.store());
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

    // Populate dir_cache for both mounts and assign a distinct st_dev to dev_b/sub.
    assert!(ctx.is_real_dir_cached(b"dev_a").unwrap());
    assert!(ctx.is_real_dir_cached(b"dev_b/sub").unwrap());
    let dev_a = ctx.dir_cache.cached_dev(b"dev_a").unwrap().unwrap();
    assert!(ctx
        .dir_cache
        .set_cached_dev_for_test(b"dev_b/sub", dev_a ^ 0x55AA));

    let actions: HashMap<Vec<u8>, Action> = writes
        .iter()
        .map(|(p, _)| (p.clone(), Action::Proceed))
        .collect();

    super::sync::syncfs_hook::reset();
    super::dir_cache::checkout_probe::reset();
    ctx.write_entries(&writes, &actions).unwrap();
    let calls = super::sync::syncfs_hook::take_count();
    let counts = super::dir_cache::checkout_probe::counts();
    drop(ctx);

    assert_eq!(
        calls, 2,
        "expected one pre-rename syncfs barrier per unique st_dev, got {calls}"
    );
    assert_eq!(
        counts.staged_file_fstats, 0,
        "expected zero per-file fstat calls when parent st_dev is cached"
    );
    assert_no_temp_files(&wc_root);
    for i in 0..per_dev {
        assert_eq!(
            read(&f, &format!("dev_a/f{i:02}.txt")).unwrap(),
            format!("alpha-{i}").as_bytes()
        );
        assert_eq!(
            read(&f, &format!("dev_b/sub/g{i:02}.txt")).unwrap(),
            format!("beta-{i}").as_bytes()
        );
    }
}

#[test]
fn linux_syncfs_flushes_wave_early_on_ancestor_conflict() {
    let mut f = setup();
    let wc_root = root(&f);
    let e_parent = file(&f, b"parent-file");
    let e_child = file(&f, b"child-file");
    let mut writes = vec![(b"pkg".to_vec(), e_parent)];
    for i in 0..super::sync::LINUX_SYNCFS_WRITE_THRESHOLD.saturating_sub(2) {
        writes.push((
            format!("other{i:02}.txt").into_bytes(),
            file(&f, format!("other-{i}").as_bytes()),
        ));
    }
    writes.push((b"PKG/child.txt".to_vec(), e_child));
    let from = current_tree(&f);
    let parent = f.idx.ops()[0].output_view.clone();
    let cache = TreeCache::new(f.repo.store());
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
    // Simulate a name-folding volume where `pkg` and `PKG/child.txt` share a
    // folded ancestor key so the wave must flush after `pkg` before staging `PKG/child.txt`.
    ctx.folding = NameFolding {
        case: true,
        ..NameFolding::default()
    };

    let actions: HashMap<Vec<u8>, Action> = writes
        .iter()
        .map(|(p, _)| (p.clone(), Action::Proceed))
        .collect();

    super::sync::syncfs_hook::reset();
    ctx.write_entries(&writes, &actions).unwrap();
    let calls = super::sync::syncfs_hook::take_count();
    drop(ctx);

    assert_eq!(
        calls, 2,
        "expected ancestor conflict to split writes into 2 pre-rename syncfs waves, got {calls}"
    );
    assert_no_temp_files(&wc_root);
    assert_eq!(read(&f, "pkg").unwrap(), b"parent-file");
    assert_eq!(read(&f, "PKG/child.txt").unwrap(), b"child-file");
}

#[cfg(target_os = "linux")]
#[test]
fn linux_small_checkouts_skip_syncfs_below_thresholds() {
    // 1. Single-file checkout invokes zero syncfs calls.
    let mut f = setup();
    let mut map = current_flat(&f);
    map = with(map, "only.txt", Some(file(&f, b"single-file-payload")));
    let to = tree_of(&f, &map);
    let from = record_restore(&mut f, &to);

    super::sync::syncfs_hook::reset();
    checkout(&f.repo, &mut f.idx, &f.device, &from, &to).unwrap();
    assert_eq!(super::sync::syncfs_hook::take_count(), 0);
    assert_no_temp_files(&root(&f));
    assert_eq!(read(&f, "only.txt").unwrap(), b"single-file-payload");

    // 2. Multi-file checkout just below both thresholds (31 writes < 32 and
    //    3 surviving dirty dirs: root + 2 subdirs < 4) invokes zero syncfs calls.
    let mut map2 = current_flat(&f);
    let mut small_paths = Vec::new();
    for i in 0..(super::sync::LINUX_SYNCFS_WRITE_THRESHOLD - 1) {
        let d = i % (super::sync::LINUX_SYNCFS_DIR_THRESHOLD - 2);
        let p = format!("small{d:02}/f{i:02}.txt");
        map2 = with(map2, &p, Some(file(&f, format!("small-{p}").as_bytes())));
        small_paths.push(p);
    }
    let to2 = tree_of(&f, &map2);
    let from2 = record_restore(&mut f, &to2);

    super::sync::syncfs_hook::reset();
    checkout(&f.repo, &mut f.idx, &f.device, &from2, &to2).unwrap();
    assert_eq!(super::sync::syncfs_hook::take_count(), 0);
    assert_no_temp_files(&root(&f));
    for p in &small_paths {
        assert_eq!(read(&f, p).unwrap(), format!("small-{p}").as_bytes());
    }

    // 3. Checkout at the file threshold (32 files) in a single directory (< 4 dirs)
    //    invokes syncfs for writes (1) and uses flush_dir_raw for the directory (0).
    let mut map3 = current_flat(&f);
    let mut flat_paths = Vec::new();
    for i in 0..super::sync::LINUX_SYNCFS_WRITE_THRESHOLD {
        let p = format!("flat{i:02}.txt");
        map3 = with(map3, &p, Some(file(&f, format!("flat-{p}").as_bytes())));
        flat_paths.push(p);
    }
    let to3 = tree_of(&f, &map3);
    let from3 = record_restore(&mut f, &to3);

    super::sync::syncfs_hook::reset();
    checkout(&f.repo, &mut f.idx, &f.device, &from3, &to3).unwrap();
    assert_eq!(super::sync::syncfs_hook::take_count(), 1);
    assert_no_temp_files(&root(&f));
    for p in &flat_paths {
        assert_eq!(read(&f, p).unwrap(), format!("flat-{p}").as_bytes());
    }

    // 4. Checkout below the file threshold (4 files < 32) across 4 subdirectories
    //    (5 surviving dirty dirs: root + 4 subdirs >= 4) invokes syncfs once in
    //    flush_dirty_dirs (1) instead of using SyncPool.
    let mut map4 = current_flat(&f);
    let mut dir_paths = Vec::new();
    for d in 0..super::sync::LINUX_SYNCFS_DIR_THRESHOLD {
        let p = format!("syncdir{d:02}/only.txt");
        map4 = with(map4, &p, Some(file(&f, format!("dir-{p}").as_bytes())));
        dir_paths.push(p);
    }
    let to4 = tree_of(&f, &map4);
    let from4 = record_restore(&mut f, &to4);

    super::sync::syncfs_hook::reset();
    checkout(&f.repo, &mut f.idx, &f.device, &from4, &to4).unwrap();
    assert_eq!(super::sync::syncfs_hook::take_count(), 1);
    assert_no_temp_files(&root(&f));
    for p in &dir_paths {
        assert_eq!(read(&f, p).unwrap(), format!("dir-{p}").as_bytes());
    }
}

#[test]
fn linux_syncfs_error_cleans_up_uncommitted_temp_files() {
    let mut f = setup();
    let paths: Vec<String> = (0..super::sync::LINUX_SYNCFS_WRITE_THRESHOLD)
        .map(|i| format!("d{}/f{i:02}.txt", i % 4))
        .collect();
    for p in &paths {
        write(&f, p, b"v1");
    }
    assert!(snap(&mut f));

    let mut map = current_flat(&f);
    for p in &paths {
        map = with(map, p, Some(file(&f, format!("v2-{p}").as_bytes())));
    }
    let to = tree_of(&f, &map);
    let from = record_restore(&mut f, &to);

    super::sync::syncfs_hook::fail_on_call(0);
    let err = checkout(&f.repo, &mut f.idx, &f.device, &from, &to).unwrap_err();
    assert_eq!(super::sync::syncfs_hook::take_count(), 1);
    assert!(
        matches!(err, CliError::Io { .. }),
        "unexpected error: {err:?}"
    );
    assert_no_temp_files(&root(&f));
    for p in &paths {
        assert_eq!(read(&f, p).unwrap(), b"v1");
    }

    // Resuming after the transient syncfs error completes the checkout.
    let report = resume_report(&f.repo, &mut f.idx, &f.device)
        .unwrap()
        .unwrap();
    assert_eq!(report.written.len(), paths.len());
    assert_no_temp_files(&root(&f));
    for p in &paths {
        assert_eq!(read(&f, p).unwrap(), format!("v2-{p}").as_bytes());
    }
}

#[test]
fn coalesced_transaction_commits_change_view_head_and_wc_cleanly() {
    use pqvcs_cli_core::head::{self, HeadTransition, LocalHead};
    use pqvcs_cli_core::ops::PendingOp;
    use pqvcs_kernel::clock::{Clock, SystemClock};
    use pqvcs_kernel::encoding::Canonical;
    use pqvcs_kernel::history::{Change, ChangeId};
    use pqvcs_kernel::record::op_type;

    let mut f = setup();
    write(&f, "a.txt", b"v1");
    assert!(snap(&mut f));
    let from = current_tree(&f);

    let mut map = current_flat(&f);
    map = with(map, "a.txt", Some(file(&f, b"v2")));
    let to = tree_of(&f, &map);

    let view_id = f.idx.current_view().unwrap().clone();
    let view = pqvcs_cli_core::helpers::load_view(f.repo.store(), &view_id).unwrap();
    let prev_wc = f.repo.workspace_working_copy(&view).unwrap().clone();
    let new_change = Change {
        id: ChangeId::random().unwrap(),
        parents: vec![prev_wc],
        predecessors: Vec::new(),
        tree: to.clone(),
        description: b"tx test".to_vec(),
        time: SystemClock.now(),
    };
    let batch = f.repo.store().batch();
    let rev_id = batch.put(&new_change.encode().unwrap()).unwrap();
    let next_view = view
        .with_workspace_revision(f.repo.workspace_name().as_bytes(), rev_id.clone())
        .unwrap();
    batch.put(&next_view.encode().unwrap()).unwrap();

    let res = execute_transaction(
        &f.repo,
        &mut f.idx,
        &f.device,
        CheckoutTx {
            from: &from,
            to: &to,
            ops: &[PendingOp {
                op_type: op_type::RESTORE,
                view: &next_view,
                created: std::slice::from_ref(&rev_id),
                second_input: None,
            }],
            batch: Some(batch),
            wc_state: None,
            cached_trees: None,
            head_transition: Some(HeadTransition {
                before: head::read(&f.repo).unwrap(),
                next: LocalHead::Attached(b"feature".to_vec()),
            }),
        },
    )
    .unwrap();

    assert_eq!(res.op_ids.len(), 1);
    assert_eq!(read(&f, "a.txt").unwrap(), b"v2");
    assert_eq!(
        head::read(&f.repo).unwrap(),
        Some(LocalHead::Attached(b"feature".to_vec()))
    );
    assert!(read_marker(&f.repo).unwrap().is_none());
    assert!(res.wc_state.is_some());
    assert_no_temp_files(&root(&f));
}

#[test]
fn coalesced_transaction_falls_back_on_enosys_and_eperm() {
    use pqvcs_cli_core::head::{self, HeadTransition, LocalHead};
    use pqvcs_cli_core::ops::PendingOp;
    use pqvcs_kernel::clock::{Clock, SystemClock};
    use pqvcs_kernel::encoding::Canonical;
    use pqvcs_kernel::history::{Change, ChangeId};
    use pqvcs_kernel::record::op_type;

    for errno in [
        rustix::io::Errno::NOSYS.raw_os_error(),
        rustix::io::Errno::PERM.raw_os_error(),
    ] {
        let mut f = setup();
        write(&f, "a.txt", b"v1");
        assert!(snap(&mut f));
        let from = current_tree(&f);

        let mut map = current_flat(&f);
        map = with(map, "a.txt", Some(file(&f, b"v2-fallback")));
        let to = tree_of(&f, &map);

        let view_id = f.idx.current_view().unwrap().clone();
        let view = pqvcs_cli_core::helpers::load_view(f.repo.store(), &view_id).unwrap();
        let prev_wc = f.repo.workspace_working_copy(&view).unwrap().clone();
        let new_change = Change {
            id: ChangeId::random().unwrap(),
            parents: vec![prev_wc],
            predecessors: Vec::new(),
            tree: to.clone(),
            description: b"fallback test".to_vec(),
            time: SystemClock.now(),
        };
        let batch = f.repo.store().batch();
        let rev_id = batch.put(&new_change.encode().unwrap()).unwrap();
        let next_view = view
            .with_workspace_revision(f.repo.workspace_name().as_bytes(), rev_id.clone())
            .unwrap();
        batch.put(&next_view.encode().unwrap()).unwrap();

        super::sync::syncfs_hook::reset();
        super::sync::syncfs_hook::fail_on_call_errno(0, errno);
        execute_transaction(
            &f.repo,
            &mut f.idx,
            &f.device,
            CheckoutTx {
                from: &from,
                to: &to,
                ops: &[PendingOp {
                    op_type: op_type::RESTORE,
                    view: &next_view,
                    created: std::slice::from_ref(&rev_id),
                    second_input: None,
                }],
                batch: Some(batch),
                wc_state: None,
                cached_trees: None,
                head_transition: Some(HeadTransition {
                    before: head::read(&f.repo).unwrap(),
                    next: LocalHead::Attached(b"fallback".to_vec()),
                }),
            },
        )
        .unwrap();

        assert_eq!(read(&f, "a.txt").unwrap(), b"v2-fallback");
        assert_eq!(
            head::read(&f.repo).unwrap(),
            Some(LocalHead::Attached(b"fallback".to_vec()))
        );
        assert!(read_marker(&f.repo).unwrap().is_none());
        assert_no_temp_files(&root(&f));
    }
}

#[test]
fn coalesced_transaction_same_tree_skips_checkout_and_commits_head_and_oplog() {
    use pqvcs_cli_core::head::{self, HeadTransition, LocalHead};
    use pqvcs_cli_core::ops::PendingOp;
    use pqvcs_kernel::clock::{Clock, SystemClock};
    use pqvcs_kernel::encoding::Canonical;
    use pqvcs_kernel::history::{Change, ChangeId};
    use pqvcs_kernel::record::op_type;

    struct ClearFault;
    impl Drop for ClearFault {
        fn drop(&mut self) {
            fault::clear();
        }
    }

    let mut f = setup();
    let init_op = f.idx.ops()[0].op_id.clone();
    head::write_transition(
        &f.repo,
        &init_op,
        None,
        &LocalHead::Attached(b"main".to_vec()),
    )
    .unwrap();
    write(&f, "a.txt", b"v1");
    assert!(snap(&mut f));
    let tree = current_tree(&f);

    let view_id = f.idx.current_view().unwrap().clone();
    let view = pqvcs_cli_core::helpers::load_view(f.repo.store(), &view_id).unwrap();
    let prev_wc = f.repo.workspace_working_copy(&view).unwrap().clone();
    let new_change = Change {
        id: ChangeId::random().unwrap(),
        parents: vec![prev_wc],
        predecessors: Vec::new(),
        tree: tree.clone(),
        description: b"same tree".to_vec(),
        time: SystemClock.now(),
    };
    let batch = f.repo.store().batch();
    let rev_id = batch.put(&new_change.encode().unwrap()).unwrap();
    let next_view = view
        .with_workspace_revision(f.repo.workspace_name().as_bytes(), rev_id.clone())
        .unwrap();
    batch.put(&next_view.encode().unwrap()).unwrap();

    // Fail if the full checkout path (marker write or checkout start) is entered.
    fault::set(|p| matches!(p, Point::MarkerWritten | Point::Started));
    let _clear = ClearFault;

    let res = execute_transaction(
        &f.repo,
        &mut f.idx,
        &f.device,
        CheckoutTx {
            from: &tree,
            to: &tree,
            ops: &[PendingOp {
                op_type: op_type::RESTORE,
                view: &next_view,
                created: std::slice::from_ref(&rev_id),
                second_input: None,
            }],
            batch: Some(batch),
            wc_state: None,
            cached_trees: None,
            head_transition: Some(HeadTransition {
                before: Some(LocalHead::Attached(b"main".to_vec())),
                next: LocalHead::Detached,
            }),
        },
    )
    .unwrap();

    assert_eq!(res.op_ids.len(), 1);
    assert_eq!(res.report, CheckoutReport::default());
    assert_eq!(head::read(&f.repo).unwrap(), Some(LocalHead::Detached));
    assert!(read_marker(&f.repo).unwrap().is_none());
    assert_no_temp_files(&root(&f));
}

#[test]
fn linux_syncfs_splits_waves_to_avoid_dir_fd_cache_evictions() {
    struct CapReset;
    impl Drop for CapReset {
        fn drop(&mut self) {
            super::dir_cache::checkout_probe::set_dir_fd_cache_cap(None);
        }
    }
    let _reset = CapReset;

    // 1. Direct write_entries with DirFdCache cap=8 (max 6 distinct parent dirs
    //    per wave) over 12 depth-1 directories x 3 files (36 files >= threshold).
    //    Wave 1 stages & commits 6 dirs (0 evictions); Wave 2 stages & commits
    //    the remaining 6 dirs (only 12 - 8 = 4 unavoidable inter-wave evictions,
    //    zero intra-wave evictions during staging or commit).
    {
        let mut f = setup();
        let wc_root = root(&f);
        let dir_count = 12usize;
        let files_per_dir = 3usize;
        let mut writes = Vec::with_capacity(dir_count * files_per_dir);
        for d in 0..dir_count {
            for i in 0..files_per_dir {
                let p = format!("w{d:02}/f{i}.txt");
                writes.push((
                    p.clone().into_bytes(),
                    file(&f, format!("v1-{p}").as_bytes()),
                ));
            }
        }
        let from = current_tree(&f);
        let parent = f.idx.ops()[0].output_view.clone();
        let cache = TreeCache::new(f.repo.store());

        super::dir_cache::checkout_probe::set_dir_fd_cache_cap(Some(8));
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
        assert_eq!(ctx.dir_cache.cap(), 8);

        let actions: HashMap<Vec<u8>, Action> = writes
            .iter()
            .map(|(p, _)| (p.clone(), Action::Proceed))
            .collect();

        super::sync::syncfs_hook::reset();
        super::dir_cache::checkout_probe::reset();
        ctx.write_entries(&writes, &actions).unwrap();
        let calls = super::sync::syncfs_hook::take_count();
        let counts = super::dir_cache::checkout_probe::counts();
        drop(ctx);

        assert_eq!(
            calls, 2,
            "expected 12 parent dirs with cap=8 (max 6/wave) to split into 2 syncfs waves, got {calls}"
        );
        assert_eq!(
            counts.dir_fd_evictions, 4,
            "expected only 4 inter-wave evictions (12 dirs - cap 8) and zero intra-wave evictions, got {}",
            counts.dir_fd_evictions
        );
        assert_no_temp_files(&wc_root);
        for (p, _) in &writes {
            let rel = std::str::from_utf8(p).unwrap();
            assert_eq!(read(&f, rel).unwrap(), format!("v1-{rel}").as_bytes());
        }
    }

    // 2. End-to-end checkout with DirFdCache cap=8 over 12 depth-1 directories x
    //    3 files splits into 2 pre-rename waves + 1 dirty-dir barrier = 3 syncfs calls.
    {
        let mut f = setup();
        let mut map = current_flat(&f);
        let mut paths = Vec::new();
        for d in 0..12 {
            for i in 0..3 {
                let p = format!("e{d:02}/f{i}.txt");
                map = with(map, &p, Some(file(&f, format!("e2e-{p}").as_bytes())));
                paths.push(p);
            }
        }
        let to = tree_of(&f, &map);
        let from = record_restore(&mut f, &to);

        super::dir_cache::checkout_probe::set_dir_fd_cache_cap(Some(8));
        super::sync::syncfs_hook::reset();
        checkout(&f.repo, &mut f.idx, &f.device, &from, &to).unwrap();
        let calls = super::sync::syncfs_hook::take_count();
        assert_eq!(
            calls, 3,
            "expected 2 pre-rename waves + 1 dirty-dir barrier = 3 syncfs calls, got {calls}"
        );
        assert_no_temp_files(&root(&f));
        for p in &paths {
            assert_eq!(read(&f, p).unwrap(), format!("e2e-{p}").as_bytes());
        }
    }
}

#[test]
fn coalesced_transaction_mixed_non_prestageable_and_regular_writes_avoid_temp_collision() {
    use pqvcs_cli_core::ops::PendingOp;
    use pqvcs_kernel::clock::{Clock, SystemClock};
    use pqvcs_kernel::encoding::Canonical;
    use pqvcs_kernel::history::{Change, ChangeId};
    use pqvcs_kernel::record::op_type;

    let mut f = setup();
    write(&f, "z_existing.txt", b"v1");
    assert!(snap(&mut f));
    let from = current_tree(&f);

    // `a_newdir/first.txt` sorts before `z_existing.txt` and its parent does
    // not exist on disk yet, so pre-staging cannot stage it. `z_existing.txt`
    // is a regular file in an existing directory. Previously, pre-staging
    // `z_existing.txt` after skipping `a_newdir/first.txt` left an unconsumed
    // `.ord-tmp-<nonce>-1` that collided with `ctx.write_entries` (`EEXIST`).
    let mut map = current_flat(&f);
    map = with(map, "a_newdir/first.txt", Some(file(&f, b"nested")));
    map = with(map, "z_existing.txt", Some(file(&f, b"v2")));
    let to = tree_of(&f, &map);

    let view_id = f.idx.current_view().unwrap().clone();
    let view = pqvcs_cli_core::helpers::load_view(f.repo.store(), &view_id).unwrap();
    let prev_wc = f.repo.workspace_working_copy(&view).unwrap().clone();
    let new_change = Change {
        id: ChangeId::random().unwrap(),
        parents: vec![prev_wc],
        predecessors: Vec::new(),
        tree: to.clone(),
        description: b"mixed writes".to_vec(),
        time: SystemClock.now(),
    };
    let batch = f.repo.store().batch();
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
            from: &from,
            to: &to,
            ops: &[PendingOp {
                op_type: op_type::RESTORE,
                view: &next_view,
                created: std::slice::from_ref(&rev_id),
                second_input: None,
            }],
            batch: Some(batch),
            wc_state: None,
            cached_trees: None,
            head_transition: None,
        },
    )
    .unwrap();

    assert_eq!(read(&f, "a_newdir/first.txt").unwrap(), b"nested");
    assert_eq!(read(&f, "z_existing.txt").unwrap(), b"v2");
    assert!(read_marker(&f.repo).unwrap().is_none());
    assert_no_temp_files(&root(&f));
}
