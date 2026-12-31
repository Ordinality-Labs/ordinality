use super::*;

#[test]
fn dir_cache_indexed_invalidation_avoids_rescanning_1000_cached_dirs() {
    let mut cache = DirCache::new(NTFS);
    for i in 0..1_000usize {
        let top = format!("Dir_{i:04}");
        let sub = format!("Dir_{i:04}/Sub");
        cache.mark_verified(top.as_bytes());
        cache.mark_verified(sub.as_bytes());
    }
    assert_eq!(cache.len(), 2_000);

    // Benchmark 1,000 invalidations (mix of hits with case-folding and misses)
    // across 1,000 cached parent directories (2,000 entries total).
    // With the folded-key BTreeMap index, each `invalidate` computes
    // `folding.key(rel)` exactly once instead of scanning and re-folding all D
    // cached entries (O(N * D) = 2,000,000 calls).
    cache.reset_fold_key_calls();
    let start = std::time::Instant::now();
    for i in 0..500usize {
        let hit_upper = format!("DIR_{i:04}");
        cache.invalidate(hit_upper.as_bytes(), NTFS);
        let miss = format!("Missing_{i:04}");
        cache.invalidate(miss.as_bytes(), NTFS);
    }
    let elapsed = start.elapsed();

    assert_eq!(
        cache.fold_key_calls(),
        1_000,
        "expected exactly 1 folding.key() call per invalidate (no scan over cached entries)"
    );
    assert_eq!(cache.len(), 1_000);
    for i in 0..500usize {
        assert!(!cache.is_verified(format!("Dir_{i:04}").as_bytes()));
        assert!(!cache.is_verified(format!("Dir_{i:04}/Sub").as_bytes()));
    }
    for i in 500..1_000usize {
        assert!(cache.is_verified(format!("Dir_{i:04}").as_bytes()));
        assert!(cache.is_verified(format!("Dir_{i:04}/Sub").as_bytes()));
    }
    // Sanity bound: 1,000 indexed invalidations should stay well under 1s even
    // on slow debug CI runners.
    assert!(
        elapsed < Duration::from_secs(1),
        "1,000 indexed DirCache invalidations took unexpectedly long: {elapsed:?}"
    );
}

#[test]
fn regular_file_unlinks_skip_dir_cache_invalidation() {
    let mut f = setup();
    write(&f, "d0/keep.txt", b"stay");
    for i in 0..10 {
        write(&f, &format!("d0/f{i}.txt"), b"remove-me");
    }
    assert!(snap(&mut f));

    // Removing regular files when `d0/keep.txt` remains (so `d0` is not pruned
    // as an empty directory) must perform zero dir-cache invalidations.
    let mut map = current_flat(&f);
    for i in 0..10 {
        map = with(map, &format!("d0/f{i}.txt"), None);
    }
    let to = tree_of(&f, &map);

    checkout_probe::reset();
    let r = go(&mut f, &to);
    let counts = checkout_probe::counts();
    assert_eq!(r.removed.len(), 10);
    assert_eq!(
        counts.dir_cache_invalidations, 0,
        "regular-file unlinks must not trigger dir-cache invalidation: {counts:?}"
    );
    assert_eq!(read(&f, "d0/keep.txt").unwrap(), b"stay");

    // Replacing a regular file at `blocker` with a directory `blocker/child.txt`
    // calls `clear_in_the_way` on the regular file (`dir_link == false`), which
    // also skips dir-cache invalidation.
    write(&f, "blocker", b"file-in-the-way");
    assert!(snap(&mut f));
    let mut map2 = current_flat(&f);
    map2 = with(map2, "blocker", None);
    map2 = with(map2, "blocker/child.txt", Some(file(&f, b"child")));
    let to2 = tree_of(&f, &map2);

    checkout_probe::reset();
    let r2 = go(&mut f, &to2);
    let counts2 = checkout_probe::counts();
    assert_eq!(r2.removed, vec![b"blocker".to_vec()]);
    assert_eq!(r2.written, vec![b"blocker/child.txt".to_vec()]);
    assert_eq!(
        counts2.dir_cache_invalidations, 0,
        "clearing a regular file in the way must not invalidate dir cache: {counts2:?}"
    );
    assert_eq!(read(&f, "blocker/child.txt").unwrap(), b"child");
}

#[cfg(not(unix))]
#[test]
fn non_unix_flush_dirty_dirs_records_log_without_spawning_sync_pool_workers() {
    let mut f = setup();
    let wc_root = root(&f);
    fs::create_dir_all(wc_root.join("a")).unwrap();
    fs::create_dir_all(wc_root.join("b")).unwrap();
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
    ctx.dirty_dirs.insert(wc_root.join("a"));
    ctx.dirty_dirs.insert(wc_root.join("b"));
    ctx.dirty_dirs.insert(wc_root.join("missing"));

    pqvcs_cli_core::repo::dir_flush_log::take();
    ctx.flush_dirty_dirs().unwrap();
    let flushed = pqvcs_cli_core::repo::dir_flush_log::take();
    assert_eq!(flushed.len(), 2);
    assert!(flushed.contains(&wc_root.join("a")));
    assert!(flushed.contains(&wc_root.join("b")));
    assert_eq!(
        ctx.sync_pool.dispatched_batches(),
        0,
        "non-Unix flush_dirty_dirs must not dispatch to SyncPool workers"
    );
}

#[cfg(windows)]
#[test]
fn windows_settled_prepass_and_step4_reuse_and_fallbacks() {
    let mut f = setup();
    let initial_files = [
        ("a.txt", b"alpha-01".as_slice()),
        ("b.txt", b"bravo-02".as_slice()),
        ("c.txt", b"charl-03".as_slice()),
        ("d.txt", b"delta-04".as_slice()),
        ("ro.txt", b"reado-05".as_slice()),
        ("locked_settled.txt", b"lockd-06".as_slice()),
    ];
    for (p, data) in initial_files {
        write(&f, p, data);
    }
    // Let files settle past FAST_PATH_MARGIN_NS (2s), then snapshot so
    // `.ord/wc-state` records settled Windows fingerprints.
    std::thread::sleep(Duration::from_millis(2200));
    assert!(snap(&mut f));

    let state = WcState::load(&f.repo).unwrap();
    assert!(matches!(
        state
            .records
            .get(b"a.txt".as_slice())
            .and_then(|r| r.fingerprint),
        Some(WcFingerprint::Windows { .. })
    ));

    // Part 1: Settled regular files hit Step 3 settled prepass AND reuse Step 3
    // in Step 4 with zero working-copy file reads.
    let mut map1 = current_flat(&f);
    map1 = with(map1, "a.txt", Some(file(&f, b"alpha-v2")));
    map1 = with(map1, "b.txt", Some(file(&f, b"bravo-v2")));
    let to1 = tree_of(&f, &map1);
    checkout_probe::reset();
    let r1 = go(&mut f, &to1);
    let c1 = checkout_probe::counts();
    assert_eq!(r1.written.len(), 2);
    assert!(r1.rescues.is_empty());
    assert_eq!(c1.settled_prepass_hits, 2, "settled hits: {c1:?}");
    assert_eq!(c1.recheck_hits, 2, "step 4 reuse hits: {c1:?}");
    assert_eq!(c1.file_reads, 0, "zero full-file reads: {c1:?}");
    assert_eq!(
        c1.windows_inspect_read_opens, 2,
        "one open per file: {c1:?}"
    );
    assert_eq!(
        c1.windows_inspect_metadata_opens, 0,
        "no fallback opens: {c1:?}"
    );
    assert_eq!(read(&f, "a.txt").unwrap(), b"alpha-v2");
    assert_eq!(read(&f, "b.txt").unwrap(), b"bravo-v2");

    // Part 1b: A settled file held open without FILE_SHARE_READ must still hit
    // settled prepass via the metadata-only `access_mode(0)` fallback with zero
    // file reads. Once modified on disk, it must miss settled prepass and read
    // bytes from the single `open_regular_file_read_nofollow` handle.
    {
        use std::os::windows::fs::OpenOptionsExt;

        let locked_state = WcState::load(&f.repo).unwrap();
        let expected_id = locked_state
            .records
            .get(b"locked_settled.txt".as_slice())
            .and_then(|r| r.state.disk_content())
            .cloned()
            .expect("locked_settled.txt must have recorded content");
        let locked_path = root(&f).join("locked_settled.txt");
        let locked_handle = fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&locked_path)
            .unwrap();
        let from = current_tree(&f);
        let parent = f.idx.ops()[0].output_view.clone();
        let cache = TreeCache::new(f.repo.store());
        let mut ctx = Ctx::new(
            &f.repo,
            &mut f.idx,
            &f.device,
            locked_state,
            parent,
            &from,
            &from,
            BTreeSet::new(),
            cache,
            false,
            None,
        )
        .unwrap();
        checkout_probe::reset();
        let disk = ctx.inspect(b"locked_settled.txt", true).unwrap();
        let c_locked = checkout_probe::counts();
        assert!(
            matches!(
                disk,
                Disk::File {
                    content: Some(ref id),
                    ..
                } if id == &expected_id
            ),
            "settled file held open without FILE_SHARE_READ must satisfy settled prepass: {disk:?}"
        );
        assert_eq!(
            c_locked.settled_prepass_hits, 1,
            "settled file without FILE_SHARE_READ must hit settled prepass: {c_locked:?}"
        );
        assert_eq!(
            c_locked.file_reads, 0,
            "settled file without FILE_SHARE_READ must perform zero file reads: {c_locked:?}"
        );
        assert_eq!(c_locked.windows_inspect_read_opens, 1, "{c_locked:?}");
        assert_eq!(c_locked.windows_inspect_metadata_opens, 1, "{c_locked:?}");
        drop(locked_handle);

        // Modifying the settled file on disk must miss settled prepass and fall
        // back to reading bytes in a single open.
        fs::write(&locked_path, b"lockd-06-changed").unwrap();
        checkout_probe::reset();
        let changed_disk = ctx.inspect(b"locked_settled.txt", true).unwrap();
        let c_changed = checkout_probe::counts();
        assert!(
            matches!(
                changed_disk,
                Disk::File {
                    content: Some(ref id),
                    ..
                } if id != &expected_id
            ),
            "changed settled file must hash new content: {changed_disk:?}"
        );
        assert_eq!(
            c_changed.settled_prepass_hits, 0,
            "changed settled file must miss settled prepass: {c_changed:?}"
        );
        assert_eq!(
            c_changed.file_reads, 1,
            "changed settled file must fall back to reading bytes: {c_changed:?}"
        );
        assert_eq!(
            c_changed.windows_inspect_read_opens, 1,
            "modified settled file must open once in Step 3: {c_changed:?}"
        );
        assert_eq!(
            c_changed.windows_inspect_metadata_opens, 0,
            "modified settled file must not perform a second metadata open: {c_changed:?}"
        );
    }

    // Part 2: Just-written file is inside FAST_PATH_MARGIN_NS (racy), so it
    // must fall back to full reads in both Step 3 and Step 4.
    // Write a distinct value and re-snapshot immediately so `snap` records
    // a fresh racy fingerprint regardless of how long Part 1 took under load.
    write(&f, "a.txt", b"alpha-v2-racy");
    assert!(snap(&mut f));
    let mut map2 = current_flat(&f);
    map2 = with(map2, "a.txt", Some(file(&f, b"alpha-v3")));
    let to2 = tree_of(&f, &map2);
    checkout_probe::reset();
    let r2 = go(&mut f, &to2);
    let c2 = checkout_probe::counts();
    assert_eq!(r2.written.len(), 1);
    assert_eq!(c2.settled_prepass_hits, 0, "racy must miss settled: {c2:?}");
    assert_eq!(c2.recheck_hits, 0, "racy must miss reuse: {c2:?}");
    assert_eq!(
        c2.file_reads, 2,
        "racy must read in Step 3 & Step 4: {c2:?}"
    );

    // Part 3: Advancing observed_ns past FAST_PATH_MARGIN_NS allows Step 4
    // reuse of a Step 3 read (1 read total, 0 duplicate reads).
    let _clock =
        checkout_probe::set_now_ns_offset(crate::wc::state::FAST_PATH_MARGIN_NS + 1_000_000_000);
    let mut map3 = current_flat(&f);
    map3 = with(map3, "b.txt", Some(file(&f, b"bravo-v3")));
    let to3 = tree_of(&f, &map3);
    checkout_probe::reset();
    let r3 = go(&mut f, &to3);
    let c3 = checkout_probe::counts();
    assert_eq!(r3.written.len(), 1);
    assert_eq!(
        c3.recheck_hits, 1,
        "non-racy file must reuse Step 3: {c3:?}"
    );
    assert_eq!(c3.file_reads, 1, "must read once in Step 3 only: {c3:?}");
    drop(_clock);

    // Part 4: File replacement (new file index with preserved mtime and size)
    // misses settled prepass and rescues the replacement bytes.
    let c_path = root(&f).join("c.txt");
    let c_mtime = fs::metadata(&c_path).unwrap().modified().unwrap();
    let c_tmp = root(&f).join(".tmp-replace-c");
    fs::write(&c_tmp, b"REPLA-03").unwrap();
    File::options()
        .write(true)
        .open(&c_tmp)
        .unwrap()
        .set_modified(c_mtime)
        .unwrap();
    fs::remove_file(&c_path).unwrap();
    #[allow(clippy::disallowed_methods)]
    fs::rename(&c_tmp, &c_path).unwrap();

    let mut map4 = current_flat(&f);
    map4 = with(map4, "c.txt", Some(file(&f, b"charl-v2")));
    let to4 = tree_of(&f, &map4);
    checkout_probe::reset();
    let r4 = go(&mut f, &to4);
    let c4 = checkout_probe::counts();
    assert_eq!(c4.settled_prepass_hits, 0);
    assert!(c4.file_reads >= 1);
    assert_eq!(r4.rescues.len(), 1);
    assert_eq!(
        content_in(&f, &r4.rescues[0].revision, "c.txt").unwrap(),
        b"REPLA-03"
    );

    // Part 5: A persisted fingerprint carrying FILE_ATTRIBUTE_REPARSE_POINT is
    // rejected from settled prepass, forcing a full read.
    let mut st5 = WcState::load(&f.repo).unwrap();
    if let Some(WcFingerprint::Windows {
        file_attributes, ..
    }) = st5
        .records
        .get_mut(b"d.txt".as_slice())
        .and_then(|r| r.fingerprint.as_mut())
    {
        *file_attributes |= 0x0000_0400; // FILE_ATTRIBUTE_REPARSE_POINT
    }
    st5.save(&f.repo).unwrap();
    let mut map5 = current_flat(&f);
    map5 = with(map5, "d.txt", Some(file(&f, b"delta-v2")));
    let to5 = tree_of(&f, &map5);
    checkout_probe::reset();
    let r5 = go(&mut f, &to5);
    let c5 = checkout_probe::counts();
    assert_eq!(r5.written.len(), 1);
    assert_eq!(c5.settled_prepass_hits, 0);
    assert!(c5.file_reads >= 1);

    // Part 6: Read-only file handling (`state::reason::READ_ONLY`) is preserved.
    let ro_path = root(&f).join("ro.txt");
    let mut perms = fs::metadata(&ro_path).unwrap().permissions();
    perms.set_readonly(true);
    fs::set_permissions(&ro_path, perms).unwrap();
    let mut map6 = current_flat(&f);
    map6 = with(map6, "ro.txt", None);
    let to6 = tree_of(&f, &map6);
    let r6 = go(&mut f, &to6);
    assert!(
        with_reasons(&f, &r6.pending)
            .iter()
            .any(|(p, reason)| p == b"ro.txt" && reason == state::reason::READ_ONLY),
        "read-only file must remain pending with READ_ONLY: {r6:?}"
    );
    let mut perms = fs::metadata(&ro_path).unwrap().permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    perms.set_readonly(false);
    fs::set_permissions(&ro_path, perms).unwrap();

    // Part 7: 8.3 short-name alias is rejected from settled prepass and Step 4
    // reuse, returning Disk::Alias instead of trusting the cached fingerprint.
    write(&f, "alias_dir/PROGRA~1", b"alias-07");
    std::thread::sleep(Duration::from_millis(2200));
    assert!(snap(&mut f));
    let old_state = WcState::load(&f.repo).unwrap();
    let from = current_tree(&f);
    let parent = f.idx.ops()[0].output_view.clone();
    let cache = TreeCache::new(f.repo.store());
    let mut ctx = Ctx::new(
        &f.repo,
        &mut f.idx,
        &f.device,
        old_state,
        parent,
        &from,
        &from,
        BTreeSet::new(),
        cache,
        false,
        None,
    )
    .unwrap();
    ctx.folding = NameFolding {
        case: true,
        normalization: Normalization::None,
    };
    // Prime the directory listing and remove `PROGRA~1` from it to model an
    // 8.3 short-name alias that answers to `symlink_metadata` but is not a
    // listed long name.
    assert!(!ctx.is_short_alias(b"alias_dir/PROGRA~1").unwrap());
    ctx.note_listing(b"alias_dir/PROGRA~1", false);
    checkout_probe::reset();
    let disk = ctx.inspect(b"alias_dir/PROGRA~1", true).unwrap();
    let c7 = checkout_probe::counts();
    assert!(
        matches!(disk, Disk::Alias),
        "8.3 alias must return Disk::Alias instead of hitting settled prepass: {disk:?}"
    );
    assert_eq!(c7.settled_prepass_hits, 0);
}

#[cfg(windows)]
#[test]
fn windows_single_open_inspection_handles_modified_dirs_symlinks_and_set_record() {
    let mut f = setup();
    write(&f, "mod.txt", b"initial-content");
    write(&f, "dir_entry/child.txt", b"child");
    let link_created =
        std::os::windows::fs::symlink_file(root(&f).join("mod.txt"), root(&f).join("link.txt"))
            .is_ok();

    std::thread::sleep(Duration::from_millis(2200));
    assert!(snap(&mut f));

    let state_before = WcState::load(&f.repo).unwrap();
    let mod_rec = state_before
        .records
        .get(b"mod.txt".as_slice())
        .expect("mod.txt must be recorded");
    assert_eq!(mod_rec.size, b"initial-content".len() as u64);
    assert!(mod_rec.mtime_ns > 0);
    assert!(matches!(
        mod_rec.fingerprint,
        Some(WcFingerprint::Windows { .. })
    ));
    if link_created {
        let link_rec = state_before
            .records
            .get(b"link.txt".as_slice())
            .expect("link.txt must be recorded");
        assert_eq!(
            link_rec.fingerprint, None,
            "symlinks must not record a regular-file Windows fingerprint"
        );
    }

    // Modify `mod.txt` in-place so the single-open inspection misses settled
    // prepass, reads from the same handle, rescues the modified bytes, and
    // records the new target via `set_record`.
    write(&f, "mod.txt", b"locally-modified-bytes");
    let mut map = current_flat(&f);
    map = with(map, "mod.txt", Some(file(&f, b"target-v2")));
    let to = tree_of(&f, &map);

    checkout_probe::reset();
    let r = go(&mut f, &to);
    let c = checkout_probe::counts();
    assert_eq!(c.settled_prepass_hits, 0);
    assert!(c.file_reads >= 1);
    assert_eq!(r.rescues.len(), 1);
    assert_eq!(
        content_in(&f, &r.rescues[0].revision, "mod.txt").unwrap(),
        b"locally-modified-bytes"
    );
    assert_eq!(read(&f, "mod.txt").unwrap(), b"target-v2");

    let state_after = WcState::load(&f.repo).unwrap();
    let mod_rec_after = state_after
        .records
        .get(b"mod.txt".as_slice())
        .expect("mod.txt must remain recorded after checkout");
    assert_eq!(mod_rec_after.size, b"target-v2".len() as u64);
    assert!(mod_rec_after.mtime_ns > 0);
    assert!(matches!(
        mod_rec_after.fingerprint,
        Some(WcFingerprint::Windows { .. })
    ));

    // Direct open-first inspection fallbacks for directories, missing paths,
    // and symlinks.
    let from = current_tree(&f);
    let parent = f.idx.ops()[0].output_view.clone();
    let cache = TreeCache::new(f.repo.store());
    let mut ctx = Ctx::new(
        &f.repo,
        &mut f.idx,
        &f.device,
        state_after,
        parent,
        &from,
        &from,
        BTreeSet::new(),
        cache,
        false,
        None,
    )
    .unwrap();

    let dir_disk = ctx.inspect(b"dir_entry", true).unwrap();
    assert!(
        matches!(dir_disk, Disk::Dir(_)),
        "directory must fall back from open_regular_file_read_nofollow to Disk::Dir: {dir_disk:?}"
    );
    let missing_disk = ctx.inspect(b"no_such_entry.txt", true).unwrap();
    assert!(
        matches!(missing_disk, Disk::Absent),
        "missing path must return Disk::Absent directly: {missing_disk:?}"
    );
    if link_created {
        let link_disk = ctx.inspect(b"link.txt", true).unwrap();
        assert!(
            matches!(
                link_disk,
                Disk::Link {
                    content: Some(_),
                    dir_link: false,
                    ..
                }
            ),
            "symlink must fall back to Disk::Link with target content: {link_disk:?}"
        );
    }
}

#[cfg(windows)]
#[test]
fn windows_single_open_inspection_handles_unreadable_file_fallback() {
    use std::os::windows::fs::OpenOptionsExt;

    let mut f = setup();
    write(&f, "locked.txt", b"locked-tracked-data");
    assert!(snap(&mut f));
    write(&f, "untracked_locked.txt", b"locked-untracked-data");

    let old_state = WcState::load(&f.repo).unwrap();
    let expected_id = old_state
        .records
        .get(b"locked.txt".as_slice())
        .and_then(|r| r.state.disk_content())
        .cloned()
        .expect("locked.txt must have recorded content");

    let locked_handle = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(0)
        .open(root(&f).join("locked.txt"))
        .unwrap();
    let untracked_handle = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(0)
        .open(root(&f).join("untracked_locked.txt"))
        .unwrap();

    let from = current_tree(&f);
    let parent = f.idx.ops()[0].output_view.clone();
    let cache = TreeCache::new(f.repo.store());
    let mut ctx = Ctx::new(
        &f.repo,
        &mut f.idx,
        &f.device,
        old_state,
        parent,
        &from,
        &from,
        BTreeSet::new(),
        cache,
        false,
        None,
    )
    .unwrap();

    checkout_probe::reset();
    let tracked_disk = ctx.inspect(b"locked.txt", true).unwrap();
    let c_tracked = checkout_probe::counts();
    assert!(
        matches!(
            tracked_disk,
            Disk::File {
                content: Some(ref id),
                ..
            } if id == &expected_id
        ),
        "unreadable tracked file must fall back to recorded_content_in: {tracked_disk:?}"
    );
    assert_eq!(c_tracked.windows_inspect_read_opens, 1, "{c_tracked:?}");
    assert_eq!(c_tracked.windows_inspect_metadata_opens, 0, "{c_tracked:?}");
    assert_eq!(
        c_tracked.file_reads, 0,
        "unreadable non-settled file must not fall back to content_with_store/File::open: {c_tracked:?}"
    );

    checkout_probe::reset();
    let untracked_disk = ctx.inspect(b"untracked_locked.txt", true).unwrap();
    let c_untracked = checkout_probe::counts();
    assert!(
        matches!(untracked_disk, Disk::File { content: None, .. }),
        "unreadable untracked file must report content: None: {untracked_disk:?}"
    );
    assert_eq!(c_untracked.windows_inspect_read_opens, 1, "{c_untracked:?}");
    assert_eq!(
        c_untracked.windows_inspect_metadata_opens, 0,
        "{c_untracked:?}"
    );
    assert_eq!(
        c_untracked.file_reads, 0,
        "unreadable untracked file must not fall back to content_with_store/File::open: {c_untracked:?}"
    );

    drop(untracked_handle);
    drop(locked_handle);
}

#[cfg(windows)]
#[test]
fn windows_checkout_captures_staged_handle_metadata_and_falls_back_for_symlinks_and_absent() {
    let mut f = setup();
    let count = super::super::sync::SYNC_INLINE_THRESHOLD + 2;
    let mut map = current_flat(&f);
    for i in 0..count {
        let name = format!("batch_{i}.txt");
        let payload = format!("batched-regular-file-{i}");
        map = with(map, &name, Some(file(&f, payload.as_bytes())));
    }
    let to = tree_of(&f, &map);

    checkout_probe::reset();
    let r = go(&mut f, &to);
    let c = checkout_probe::counts();
    assert_eq!(r.written.len(), count);
    assert_eq!(
        c.windows_set_record_captured_hits, count as u64,
        "batched regular file writes must reuse metadata captured from staged handles: {c:?}"
    );
    assert_eq!(
        c.windows_set_record_path_opens, 0,
        "batched regular file writes must not reopen paths in set_record: {c:?}"
    );

    let state_after_batch = WcState::load(&f.repo).unwrap();
    for i in 0..count {
        let name = format!("batch_{i}.txt");
        let rec = state_after_batch
            .records
            .get(name.as_bytes())
            .expect("written regular file must be recorded");
        let on_disk =
            pqvcs_cli_core::windows_file_info::record_metadata_for_path(&root(&f).join(&name))
                .unwrap();
        assert_eq!((rec.size, rec.mtime_ns, rec.fingerprint), on_disk);
        assert!(matches!(
            rec.fingerprint,
            Some(WcFingerprint::Windows { .. })
        ));
    }

    // Exercise Ctx::write directly for a single regular file, plus symlink and
    // Staged::Absent fallback behavior.
    let wc_root = root(&f);
    let single_entry = file(&f, b"single-ctx-write-payload");
    let sym_entry = Entry {
        kind: EntryKind::Symlink,
        target: blob(&f, b"single_write.txt"),
    };
    let absent_conflict = Entry {
        kind: EntryKind::Conflict,
        target: blob(&f, b"absent-conflict"),
    };
    let from = current_tree(&f);
    let parent = f.idx.ops()[0].output_view.clone();
    let cache = TreeCache::new(f.repo.store());
    let mut ctx = Ctx::new(
        &f.repo,
        &mut f.idx,
        &f.device,
        state_after_batch,
        parent,
        &from,
        &from,
        BTreeSet::new(),
        cache,
        false,
        None,
    )
    .unwrap();

    checkout_probe::reset();
    ctx.write(b"single_write.txt", &single_entry).unwrap();
    let c_single = checkout_probe::counts();
    assert_eq!(
        c_single.windows_set_record_captured_hits, 1,
        "Ctx::write must reuse metadata captured from its staged File handle: {c_single:?}"
    );
    assert_eq!(
        c_single.windows_set_record_path_opens, 0,
        "Ctx::write must not reopen the written file in set_record: {c_single:?}"
    );
    let single_rec = ctx
        .next_record(b"single_write.txt")
        .expect("single_write.txt must be recorded");
    let single_on_disk = pqvcs_cli_core::windows_file_info::record_metadata_for_path(
        &wc_root.join("single_write.txt"),
    )
    .unwrap();
    assert_eq!(
        (single_rec.size, single_rec.mtime_ns, single_rec.fingerprint),
        single_on_disk
    );

    // Symlink checkout: when the OS permits true symlinks (no PendingSync::File),
    // set_record falls back to record_metadata_for_path and records fingerprint = None.
    checkout_probe::reset();
    ctx.write(b"sym_entry.txt", &sym_entry).unwrap();
    let c_sym = checkout_probe::counts();
    let sym_rec = ctx
        .next_record(b"sym_entry.txt")
        .expect("sym_entry.txt must be recorded");
    if matches!(sym_rec.state, PathState::Normal(_)) {
        assert_eq!(
            c_sym.windows_set_record_captured_hits, 0,
            "true symlinks do not hold a PendingSync::File handle: {c_sym:?}"
        );
        assert_eq!(
            c_sym.windows_set_record_path_opens, 1,
            "true symlinks must fall back to record_metadata_for_path: {c_sym:?}"
        );
        assert_eq!(sym_rec.fingerprint, None);
    }

    // Staged::Absent has no staged file handle and must fall back to
    // record_metadata_for_path (returning (0, 0, None) when absent on disk).
    let absent_prepared = PreparedWrite::Staged {
        abs: wc_root.join("absent_conflict.txt"),
        staged: Staged::Absent {
            state: PathState::ConflictWritten {
                conflict: absent_conflict.target.clone(),
                written: None,
            },
        },
        pending_sync: PendingSync::None,
    };
    checkout_probe::reset();
    ctx.commit_prepared_write(
        b"absent_conflict.txt",
        &absent_conflict,
        absent_prepared,
        None,
    )
    .unwrap();
    let c_absent = checkout_probe::counts();
    assert_eq!(
        c_absent.windows_set_record_captured_hits, 0,
        "Staged::Absent must not report a captured handle hit: {c_absent:?}"
    );
    assert_eq!(
        c_absent.windows_set_record_path_opens, 1,
        "Staged::Absent must fall back to record_metadata_for_path: {c_absent:?}"
    );
    let absent_rec = ctx
        .next_record(b"absent_conflict.txt")
        .expect("absent_conflict.txt must be recorded");
    assert_eq!(
        (absent_rec.size, absent_rec.mtime_ns, absent_rec.fingerprint),
        (0, 0, None)
    );
}
