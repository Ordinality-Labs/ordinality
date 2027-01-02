#![cfg(unix)]

use super::dir_cache::{
    checkout_probe, configured_dir_fd_cache_cap, dir_fd_cache_cap_for_nofile,
    target_nofile_soft_limit, DirFdCache, DirLookup, DEFAULT_DIR_FD_CACHE_CAP,
    MAX_DIR_FD_CACHE_CAP, MIN_DIR_FD_CACHE_CAP, TARGET_NOFILE_SOFT_LIMIT,
};
use super::*;
use crate::wc::portable::Normalization;
use crate::wc::test_support::{current_tree, root, setup};
use rustix::process::Rlimit;

const NTFS: NameFolding = NameFolding {
    case: true,
    normalization: Normalization::None,
};

const APFS: NameFolding = NameFolding {
    case: true,
    normalization: Normalization::Canonical,
};

#[test]
fn configured_dir_fd_cache_cap_scales_with_rlimit_and_honors_override() {
    struct CapReset;
    impl Drop for CapReset {
        fn drop(&mut self) {
            checkout_probe::set_dir_fd_cache_cap(None);
        }
    }
    let _reset = CapReset;

    // Fallback when soft limit is unavailable (RLIM_INFINITY / None).
    assert_eq!(dir_fd_cache_cap_for_nofile(None), DEFAULT_DIR_FD_CACHE_CAP);

    // Below 256: reserve half the soft limit, clamped to lower floor of 64.
    assert_eq!(dir_fd_cache_cap_for_nofile(Some(0)), MIN_DIR_FD_CACHE_CAP);
    assert_eq!(dir_fd_cache_cap_for_nofile(Some(64)), MIN_DIR_FD_CACHE_CAP);
    assert_eq!(dir_fd_cache_cap_for_nofile(Some(100)), MIN_DIR_FD_CACHE_CAP);
    assert_eq!(dir_fd_cache_cap_for_nofile(Some(128)), 64);
    assert_eq!(dir_fd_cache_cap_for_nofile(Some(200)), 100);
    assert_eq!(dir_fd_cache_cap_for_nofile(Some(255)), 127);

    // At or above 256: reserve 128 descriptors for staging/sync/repo/std streams.
    assert_eq!(dir_fd_cache_cap_for_nofile(Some(256)), 128);
    assert_eq!(dir_fd_cache_cap_for_nofile(Some(512)), 384);
    assert_eq!(dir_fd_cache_cap_for_nofile(Some(1024)), 896);
    assert_eq!(dir_fd_cache_cap_for_nofile(Some(4096)), 3968);
    assert_eq!(dir_fd_cache_cap_for_nofile(Some(4224)), 4096);

    // Upper ceiling clamp at 4096.
    assert_eq!(
        dir_fd_cache_cap_for_nofile(Some(8192)),
        MAX_DIR_FD_CACHE_CAP
    );
    assert_eq!(
        dir_fd_cache_cap_for_nofile(Some(u64::MAX)),
        MAX_DIR_FD_CACHE_CAP
    );

    // Soft-limit raise target across low, equal, and high hard limits.
    assert_eq!(
        target_nofile_soft_limit(Rlimit {
            current: Some(1024),
            maximum: Some(512),
        }),
        None,
        "must never lower soft limit even if hard limit is lower"
    );
    assert_eq!(
        target_nofile_soft_limit(Rlimit {
            current: Some(1024),
            maximum: Some(1024),
        }),
        None,
        "hard-capped 1024 environment is a no-op"
    );
    assert_eq!(
        target_nofile_soft_limit(Rlimit {
            current: Some(1024),
            maximum: Some(2048),
        }),
        Some(2048),
        "raises soft limit up to intermediate hard limit"
    );
    assert_eq!(
        target_nofile_soft_limit(Rlimit {
            current: Some(1024),
            maximum: Some(TARGET_NOFILE_SOFT_LIMIT),
        }),
        Some(TARGET_NOFILE_SOFT_LIMIT),
        "raises soft limit to target when hard limit equals target"
    );
    assert_eq!(
        target_nofile_soft_limit(Rlimit {
            current: Some(1024),
            maximum: Some(1_048_576),
        }),
        Some(TARGET_NOFILE_SOFT_LIMIT),
        "caps raise at TARGET_NOFILE_SOFT_LIMIT under high hard limit"
    );
    assert_eq!(
        target_nofile_soft_limit(Rlimit {
            current: Some(1024),
            maximum: None,
        }),
        Some(TARGET_NOFILE_SOFT_LIMIT),
        "caps raise at TARGET_NOFILE_SOFT_LIMIT when hard limit is unlimited"
    );
    assert_eq!(
        target_nofile_soft_limit(Rlimit {
            current: Some(TARGET_NOFILE_SOFT_LIMIT),
            maximum: Some(1_048_576),
        }),
        None,
        "no-op when soft limit already meets target"
    );
    assert_eq!(
        target_nofile_soft_limit(Rlimit {
            current: Some(TARGET_NOFILE_SOFT_LIMIT + 4096),
            maximum: Some(1_048_576),
        }),
        None,
        "must never lower a soft limit already above target"
    );
    assert_eq!(
        target_nofile_soft_limit(Rlimit {
            current: None,
            maximum: None,
        }),
        None,
        "must never lower an unlimited soft limit"
    );

    // Default cap queries live RLIMIT_NOFILE and stays within [64, 4096].
    checkout_probe::set_dir_fd_cache_cap(None);
    let live_cap = configured_dir_fd_cache_cap();
    assert!(
        (MIN_DIR_FD_CACHE_CAP..=MAX_DIR_FD_CACHE_CAP).contains(&live_cap),
        "live configured cap {live_cap} out of [{MIN_DIR_FD_CACHE_CAP}, {MAX_DIR_FD_CACHE_CAP}]"
    );

    // Test override takes precedence.
    checkout_probe::set_dir_fd_cache_cap(Some(3));
    assert_eq!(configured_dir_fd_cache_cap(), 3);
}

#[test]
fn dir_fd_cache_lru_order_eviction_counts_and_emfile_shrink_retry() {
    struct ProbeReset;
    impl Drop for ProbeReset {
        fn drop(&mut self) {
            checkout_probe::set_next_dir_open_errno(None);
        }
    }
    let _reset = ProbeReset;

    let f = setup();
    let wc_root = root(&f);
    for i in 0..8 {
        fs::create_dir_all(wc_root.join(format!("d{i}"))).unwrap();
    }

    let mut cache = DirFdCache::new(&wc_root, 3, NameFolding::default()).unwrap();
    checkout_probe::reset();

    // Fill cache to capacity: LRU tail is d0, MRU head is d2.
    assert!(matches!(
        cache.resolve(&wc_root, b"d0").unwrap(),
        DirLookup::Dir(_)
    ));
    assert!(matches!(
        cache.resolve(&wc_root, b"d1").unwrap(),
        DirLookup::Dir(_)
    ));
    assert!(matches!(
        cache.resolve(&wc_root, b"d2").unwrap(),
        DirLookup::Dir(_)
    ));
    assert_eq!(cache.len(), 3);
    assert_eq!(checkout_probe::counts().dir_fd_evictions, 0);

    // Promote d0 to MRU via cache hit; now d1 is the LRU tail.
    assert!(matches!(
        cache.resolve(&wc_root, b"d0").unwrap(),
        DirLookup::Dir(_)
    ));
    assert_eq!(checkout_probe::counts().dir_fd_evictions, 0);

    // Inserting d3 must evict d1 (the LRU tail), keeping d0, d2, d3.
    assert!(matches!(
        cache.resolve(&wc_root, b"d3").unwrap(),
        DirLookup::Dir(_)
    ));
    assert_eq!(cache.len(), 3);
    assert!(cache.contains(b"d0"));
    assert!(!cache.contains(b"d1"));
    assert!(cache.contains(b"d2"));
    assert!(cache.contains(b"d3"));
    assert_eq!(checkout_probe::counts().dir_fd_evictions, 1);

    // Exact-verified hit also promotes d2 to MRU, making d0 the LRU tail.
    cache.mark_exact_verified(b"d2");
    assert!(cache.is_exact_verified(b"d2"));
    assert!(matches!(
        cache.resolve(&wc_root, b"d4").unwrap(),
        DirLookup::Dir(_)
    ));
    assert!(!cache.contains(b"d0"));
    assert!(cache.contains(b"d2"));
    assert!(cache.contains(b"d3"));
    assert!(cache.contains(b"d4"));
    assert_eq!(checkout_probe::counts().dir_fd_evictions, 2);

    // Verify EMFILE shrink-and-retry: with 6 cached entries (cap 8), an EMFILE
    // on openat evicts half (3 LRU entries), shrinks cap to 3, retries once,
    // and inserts the new entry while keeping len <= shrunk cap.
    let mut cache2 = DirFdCache::new(&wc_root, 8, NameFolding::default()).unwrap();
    checkout_probe::reset();

    #[cfg(target_os = "linux")]
    let mut tracked_fds: Vec<(std::os::fd::RawFd, u64, u64)> = Vec::new();
    #[cfg(target_os = "linux")]
    let assert_fd_not_bound_to = |raw_fd: std::os::fd::RawFd, dev: u64, ino: u64, label: &str| {
        use std::os::unix::fs::MetadataExt;
        if let Ok(meta) = fs::metadata(format!("/proc/self/fd/{raw_fd}")) {
            assert_ne!(
                (meta.dev(), meta.ino()),
                (dev, ino),
                "evicted FD {raw_fd} for {label} must not remain open to its original directory"
            );
        }
    };

    for i in 0..6 {
        let name = format!("d{i}");
        let lookup = cache2.resolve(&wc_root, name.as_bytes()).unwrap();
        let DirLookup::Dir(fd) = lookup else {
            panic!("expected DirLookup::Dir for {name}");
        };
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;
            use std::os::unix::fs::MetadataExt;
            let raw_fd = fd.as_raw_fd();
            let meta = fs::metadata(format!("/proc/self/fd/{raw_fd}")).unwrap();
            tracked_fds.push((raw_fd, meta.dev(), meta.ino()));
        }
        #[cfg(not(target_os = "linux"))]
        let _ = fd;
    }
    assert_eq!(cache2.len(), 6);
    assert_eq!(cache2.live_slot_count(), 6);
    assert_eq!(cache2.cap(), 8);
    assert_eq!(checkout_probe::counts().dir_fd_drops, 0);

    checkout_probe::set_next_dir_open_errno(Some(rustix::io::Errno::MFILE));
    assert!(matches!(
        cache2.resolve(&wc_root, b"d6").unwrap(),
        DirLookup::Dir(_)
    ));
    assert_eq!(
        cache2.cap(),
        3,
        "cap should shrink to half the cached count"
    );
    assert_eq!(cache2.len(), 3, "len must stay within shrunk cap");
    assert_eq!(
        cache2.live_slot_count(),
        cache2.len(),
        "evicted slots must be cleared to None immediately"
    );
    assert!(cache2.contains(b"d6"));
    assert!(!cache2.contains(b"d0"));
    assert!(!cache2.contains(b"d1"));
    assert!(!cache2.contains(b"d2"));
    assert!(!cache2.contains(b"d3"));
    assert_eq!(
        checkout_probe::counts().dir_fd_evictions,
        4,
        "3 evicted on EMFILE + 1 evicted on inserting d6 into shrunk cap=3"
    );
    assert_eq!(
        checkout_probe::counts().dir_fd_drops,
        4,
        "all 4 evicted OwnedFds must be dropped immediately on EMFILE shrink-and-retry"
    );

    #[cfg(target_os = "linux")]
    for (idx, &(raw_fd, dev, ino)) in tracked_fds.iter().take(4).enumerate() {
        assert_fd_not_bound_to(raw_fd, dev, ino, &format!("d{idx}"));
    }

    // Verify ENFILE also shrinks cap further (3 -> evict 1 -> cap=2) and retries.
    checkout_probe::set_next_dir_open_errno(Some(rustix::io::Errno::NFILE));
    assert!(matches!(
        cache2.resolve(&wc_root, b"d7").unwrap(),
        DirLookup::Dir(_)
    ));
    assert_eq!(cache2.cap(), 2);
    assert_eq!(cache2.len(), 2);
    assert_eq!(
        cache2.live_slot_count(),
        cache2.len(),
        "evicted slots must be cleared to None immediately on ENFILE"
    );
    assert!(!cache2.contains(b"d4"));
    assert!(!cache2.contains(b"d5"));
    assert!(cache2.contains(b"d6"));
    assert!(cache2.contains(b"d7"));
    assert_eq!(
        checkout_probe::counts().dir_fd_evictions,
        6,
        "1 evicted on ENFILE + 1 evicted on inserting d7 into shrunk cap=2"
    );
    assert_eq!(
        checkout_probe::counts().dir_fd_drops,
        6,
        "all 2 newly evicted OwnedFds must be dropped immediately on ENFILE shrink-and-retry"
    );

    #[cfg(target_os = "linux")]
    for (offset, &(raw_fd, dev, ino)) in tracked_fds.iter().skip(4).take(2).enumerate() {
        assert_fd_not_bound_to(raw_fd, dev, ino, &format!("d{}", offset + 4));
    }
}

#[test]
fn dir_fd_cache_invalidate_evicts_folded_aliases_and_clears_exact_verified() {
    let f = setup();
    let wc_root = root(&f);
    for rel in [
        "Dir",
        "dir",
        "dir/sub",
        "DIR/sub/leaf",
        "dir2",
        "other/dir",
        "cafe\u{0301}",
        "cafe\u{0301}/sub",
        "cafe2",
    ] {
        fs::create_dir_all(wc_root.join(rel)).unwrap();
    }

    let mut cache = DirFdCache::new(&wc_root, 64, NameFolding::default()).unwrap();
    assert!(cache.is_exact_verified(b""));

    // Case-folding (NTFS): invalidating `Dir` evicts `Dir`, `dir`, and folded
    // descendants while preserving siblings and unrelated prefixes.
    for d in [
        b"Dir".as_slice(),
        b"dir",
        b"dir/sub",
        b"DIR/sub/leaf",
        b"dir2",
        b"other/dir",
    ] {
        assert!(matches!(
            cache.resolve(&wc_root, d).unwrap(),
            DirLookup::Dir(_)
        ));
        assert!(!cache.is_exact_verified(d));
        cache.mark_exact_verified(d);
        assert!(cache.is_exact_verified(d));
    }
    cache.invalidate(b"Dir", NTFS);
    for evicted in [b"Dir".as_slice(), b"dir", b"dir/sub", b"DIR/sub/leaf"] {
        assert!(!cache.contains(evicted));
        assert!(!cache.is_exact_verified(evicted));
    }
    assert!(cache.contains(b"dir2"));
    assert!(cache.is_exact_verified(b"dir2"));
    assert!(cache.contains(b"other/dir"));
    assert!(cache.is_exact_verified(b"other/dir"));

    // Normalization-folding (APFS): invalidating NFC evicts NFD alias and
    // descendants while preserving unrelated siblings.
    for d in [
        "cafe\u{0301}".as_bytes(),
        "cafe\u{0301}/sub".as_bytes(),
        b"cafe2".as_slice(),
    ] {
        assert!(matches!(
            cache.resolve(&wc_root, d).unwrap(),
            DirLookup::Dir(_)
        ));
        cache.mark_exact_verified(d);
    }
    cache.invalidate("Caf\u{00e9}".as_bytes(), APFS);
    assert!(!cache.contains("cafe\u{0301}".as_bytes()));
    assert!(!cache.is_exact_verified("cafe\u{0301}".as_bytes()));
    assert!(!cache.contains("cafe\u{0301}/sub".as_bytes()));
    assert!(!cache.is_exact_verified("cafe\u{0301}/sub".as_bytes()));
    assert!(cache.contains(b"cafe2"));
    assert!(cache.is_exact_verified(b"cafe2"));

    // Exact-byte mode: invalidating `Dir` keeps `dir` and `dir/sub`.
    let exact = NameFolding::default();
    fs::create_dir_all(wc_root.join("Dir/sub")).unwrap();
    for d in [b"Dir".as_slice(), b"Dir/sub", b"dir", b"dir/sub"] {
        assert!(matches!(
            cache.resolve(&wc_root, d).unwrap(),
            DirLookup::Dir(_)
        ));
        cache.mark_exact_verified(d);
    }
    cache.invalidate(b"Dir", exact);
    assert!(!cache.contains(b"Dir"));
    assert!(!cache.contains(b"Dir/sub"));
    assert!(cache.contains(b"dir"));
    assert!(cache.is_exact_verified(b"dir"));
    assert!(cache.contains(b"dir/sub"));
    assert!(cache.is_exact_verified(b"dir/sub"));

    // Empty path clears the entire cache.
    cache.invalidate(b"", APFS);
    assert_eq!(cache.len(), 0);
    assert!(!cache.is_exact_verified(b"dir"));
    assert!(cache.is_exact_verified(b""));
}

#[test]
fn dir_fd_cache_indexed_invalidation_avoids_rescanning_cached_dirs() {
    let f = setup();
    let wc_root = root(&f);
    let parent_count = 100usize;
    for i in 0..parent_count {
        fs::create_dir_all(wc_root.join(format!("Dir_{i:04}/Sub"))).unwrap();
    }

    let mut cache = DirFdCache::new(&wc_root, parent_count * 2 + 16, NTFS).unwrap();
    for i in 0..parent_count {
        let sub = format!("Dir_{i:04}/Sub");
        assert!(matches!(
            cache.resolve(&wc_root, sub.as_bytes()).unwrap(),
            DirLookup::Dir(_)
        ));
    }
    assert_eq!(cache.len(), parent_count * 2);

    // Perform `parent_count` invalidations (half folded hits with descendants,
    // half misses). With the BTreeMap folded-key index, each `invalidate`
    // invokes `folding.key()` exactly once instead of rescanning all cached FDs.
    cache.reset_fold_key_calls();
    for i in 0..(parent_count / 2) {
        let hit_upper = format!("DIR_{i:04}");
        cache.invalidate(hit_upper.as_bytes(), NTFS);
        let miss = format!("Missing_{i:04}");
        cache.invalidate(miss.as_bytes(), NTFS);
    }
    assert_eq!(
        cache.fold_key_calls(),
        parent_count,
        "expected exactly 1 folding.key() call per invalidate (no scan over cached entries)"
    );
    assert_eq!(cache.len(), parent_count);
    for i in 0..(parent_count / 2) {
        assert!(!cache.contains(format!("Dir_{i:04}").as_bytes()));
        assert!(!cache.contains(format!("Dir_{i:04}/Sub").as_bytes()));
    }
    for i in (parent_count / 2)..parent_count {
        assert!(cache.contains(format!("Dir_{i:04}").as_bytes()));
        assert!(cache.contains(format!("Dir_{i:04}/Sub").as_bytes()));
    }

    // Verify LRU eviction and free-slot reuse remove stale `by_folded` entries
    // so invalidating an evicted key never evicts the new occupant of its slot.
    let mut small = DirFdCache::new(&wc_root, 3, NTFS).unwrap();
    for i in 0..3 {
        let name = format!("Dir_{i:04}");
        assert!(matches!(
            small.resolve(&wc_root, name.as_bytes()).unwrap(),
            DirLookup::Dir(_)
        ));
    }
    // Evicts LRU `Dir_0000` (slot 0) and reuses its slot for `Dir_0003`.
    assert!(matches!(
        small.resolve(&wc_root, b"Dir_0003").unwrap(),
        DirLookup::Dir(_)
    ));
    assert!(!small.contains(b"Dir_0000"));
    assert!(small.contains(b"Dir_0003"));
    small.reset_fold_key_calls();
    small.invalidate(b"DIR_0000", NTFS);
    assert_eq!(small.fold_key_calls(), 1);
    assert_eq!(small.len(), 3);
    assert!(
        small.contains(b"Dir_0003"),
        "invalidating evicted key must not affect the new occupant of its reused slot"
    );
    small.invalidate(b"DIR_0003", NTFS);
    assert!(!small.contains(b"Dir_0003"));
    assert_eq!(small.len(), 2);
    // Re-insert into the freed slot and verify it is indexed properly.
    assert!(matches!(
        small.resolve(&wc_root, b"Dir_0004").unwrap(),
        DirLookup::Dir(_)
    ));
    assert_eq!(small.len(), 3);
    small.invalidate(b"DIR_0004", NTFS);
    assert!(!small.contains(b"Dir_0004"));
    assert_eq!(small.len(), 2);

    // Verify NameFolding mode switches rebuild the index once and subsequent
    // invalidations in the new mode invoke `folding.key()` once per call.
    fs::create_dir_all(wc_root.join("cafe\u{0301}/sub")).unwrap();
    let mut mode_cache = DirFdCache::new(&wc_root, 16, NTFS).unwrap();
    for d in [
        b"Dir_0000".as_slice(),
        b"Dir_0001",
        "cafe\u{0301}/sub".as_bytes(),
    ] {
        assert!(matches!(
            mode_cache.resolve(&wc_root, d).unwrap(),
            DirLookup::Dir(_)
        ));
    }
    // Cached entries: Dir_0000, Dir_0001, cafe\u{0301}, cafe\u{0301}/sub (4 total).
    assert_eq!(mode_cache.len(), 4);
    mode_cache.reset_fold_key_calls();
    mode_cache.invalidate("Caf\u{00e9}".as_bytes(), APFS);
    assert_eq!(
        mode_cache.fold_key_calls(),
        5,
        "switching NTFS -> APFS should rebuild 4 cached entries + 1 target key"
    );
    assert!(!mode_cache.contains("cafe\u{0301}".as_bytes()));
    assert!(!mode_cache.contains("cafe\u{0301}/sub".as_bytes()));
    assert!(mode_cache.contains(b"Dir_0000"));
    assert!(mode_cache.contains(b"Dir_0001"));

    mode_cache.reset_fold_key_calls();
    mode_cache.invalidate(b"Missing", APFS);
    assert_eq!(
        mode_cache.fold_key_calls(),
        1,
        "subsequent invalidation in APFS mode must not rebuild index"
    );

    // Switch to exact-byte mode: `DIR_0000` must not evict `Dir_0000`.
    mode_cache.reset_fold_key_calls();
    mode_cache.invalidate(b"DIR_0000", NameFolding::default());
    assert_eq!(
        mode_cache.fold_key_calls(),
        3,
        "switching APFS -> exact should rebuild 2 cached entries + 1 target key"
    );
    assert!(mode_cache.contains(b"Dir_0000"));
    mode_cache.reset_fold_key_calls();
    mode_cache.invalidate(b"Dir_0000", NameFolding::default());
    assert_eq!(mode_cache.fold_key_calls(), 1);
    assert!(!mode_cache.contains(b"Dir_0000"));
    assert!(mode_cache.contains(b"Dir_0001"));
}

#[test]
fn make_parents_caches_exact_spelling_on_folding_volumes_and_reverifies_on_invalidation() {
    let mut f = setup();
    fs::create_dir_all(root(&f).join("dir/sub")).unwrap();
    fs::create_dir_all(root(&f).join("dir/sub2")).unwrap();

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
    ctx.folding = APFS;

    // First write into existing `dir/sub` verifies `dir` and `dir/sub` once.
    assert_eq!(ctx.make_parents(b"dir/sub/f1.txt").unwrap(), Ok(()));
    assert_eq!(ctx.other_alias_checks, 2);
    assert!(ctx.dir_cache.is_exact_verified(b"dir"));
    assert!(ctx.dir_cache.is_exact_verified(b"dir/sub"));

    // Subsequent sibling writes into `dir/sub` hit the O(1) fast path without
    // re-running `other_alias_of`.
    assert_eq!(ctx.make_parents(b"dir/sub/f2.txt").unwrap(), Ok(()));
    assert_eq!(ctx.make_parents(b"dir/sub/f3.txt").unwrap(), Ok(()));
    assert_eq!(ctx.other_alias_checks, 2);

    // Writing into sibling directory `dir/sub2` reuses exact-verified `dir`
    // and only checks `dir/sub2` once.
    assert_eq!(ctx.make_parents(b"dir/sub2/f4.txt").unwrap(), Ok(()));
    assert_eq!(ctx.other_alias_checks, 3);
    assert_eq!(ctx.make_parents(b"dir/sub2/f5.txt").unwrap(), Ok(()));
    assert_eq!(ctx.other_alias_checks, 3);

    // Invalidating `dir/sub` clears its exact-verified state so the next write
    // re-verifies `dir/sub` (while `dir` remains verified).
    ctx.invalidate_dir_cache(b"dir/sub");
    assert!(!ctx.dir_cache.is_exact_verified(b"dir/sub"));
    assert!(ctx.dir_cache.is_exact_verified(b"dir"));
    assert_eq!(ctx.make_parents(b"dir/sub/f6.txt").unwrap(), Ok(()));
    assert_eq!(ctx.other_alias_checks, 4);
    assert_eq!(ctx.make_parents(b"dir/sub/f7.txt").unwrap(), Ok(()));
    assert_eq!(ctx.other_alias_checks, 4);

    // `clear_alias_dir` removes the empty directory and invalidates its cache
    // entry, forcing `make_parents` to recreate and re-cache it cleanly.
    assert!(ctx.clear_alias_dir(b"dir/sub").unwrap());
    assert!(!ctx.dir_cache.contains(b"dir/sub"));
    assert!(!ctx.dir_cache.is_exact_verified(b"dir/sub"));
    assert_eq!(ctx.make_parents(b"dir/sub/f8.txt").unwrap(), Ok(()));
    assert!(ctx.dir_cache.is_exact_verified(b"dir/sub"));
    assert_eq!(ctx.make_parents(b"dir/sub/f9.txt").unwrap(), Ok(()));
    assert_eq!(ctx.other_alias_checks, 4);
}

#[test]
fn search_only_ancestor_checkout_succeeds_under_apfs_folding() {
    use super::tests::{current_flat, tree_of, with, with_folding};
    use crate::wc::test_support::{file, read, record_restore, snap_changed as snap, write};
    use std::os::unix::fs::PermissionsExt;

    let mut f = with_folding(setup(), APFS);
    write(&f, "private/docs/notes.txt", b"old");
    assert!(snap(&mut f));

    let map = with(
        current_flat(&f),
        "private/docs/notes.txt",
        Some(file(&f, b"new")),
    );
    let to = tree_of(&f, &map);
    let from = record_restore(&mut f, &to);

    let private = root(&f).join("private");
    let docs = private.join("docs");
    fs::set_permissions(&docs, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&private, fs::Permissions::from_mode(0o100)).unwrap();
    if File::open(&private).is_ok() {
        fs::set_permissions(&private, fs::Permissions::from_mode(0o755)).unwrap();
        return;
    }

    fault::set(|p| *p == Point::PathDone(1));
    let crashed = checkout(&f.repo, &mut f.idx, &f.device, &from, &to);
    fault::clear();
    assert!(crashed.is_err());
    assert!(marker_path(&f.repo).exists());
    assert_eq!(
        read(&f, "private/docs/notes.txt").unwrap(),
        b"new",
        "{crashed:?}"
    );

    pqvcs_cli_core::repo::dir_flush_log::take();
    let resumed = resume_report(&f.repo, &mut f.idx, &f.device);
    fs::set_permissions(&private, fs::Permissions::from_mode(0o755)).unwrap();
    let report = resumed.unwrap().unwrap();
    assert!(report.written.is_empty());
    assert!(report.removed.is_empty());
    assert!(!marker_path(&f.repo).exists());

    let flushed = pqvcs_cli_core::repo::dir_flush_log::take();
    assert!(
        flushed.contains(&docs),
        "expected {docs:?} flush: {flushed:?}"
    );
    assert!(
        !flushed.contains(&private),
        "unchanged search-only ancestor {private:?} should not be flushed: {flushed:?}"
    );
}

#[test]
fn search_only_mutated_parent_fails_closed_under_apfs_folding() {
    let _real_fsync = pqvcs_kernel::sync_policy::ForceRealFsyncGuard::enter();
    use super::tests::{current_flat, tree_of, with, with_folding};
    use crate::wc::test_support::{file, read, record_restore, snap_changed as snap, write};
    use std::os::unix::fs::PermissionsExt;

    let mut f = with_folding(setup(), APFS);
    write(&f, "private/keep.txt", b"keep");
    assert!(snap(&mut f));

    let map = with(
        current_flat(&f),
        "private/sub/new.txt",
        Some(file(&f, b"new")),
    );
    let to = tree_of(&f, &map);
    let from = record_restore(&mut f, &to);

    let private = root(&f).join("private");
    fs::set_permissions(&private, fs::Permissions::from_mode(0o300)).unwrap();
    if File::open(&private).is_ok() {
        fs::set_permissions(&private, fs::Permissions::from_mode(0o755)).unwrap();
        return;
    }

    fault::set(|p| *p == Point::PathDone(1));
    let crashed = checkout(&f.repo, &mut f.idx, &f.device, &from, &to);
    fault::clear();
    assert!(crashed.is_err());
    assert!(marker_path(&f.repo).exists());
    assert_eq!(
        read(&f, "private/sub/new.txt").as_deref(),
        Some(b"new".as_slice()),
        "{crashed:?}"
    );

    let blocked = resume_report(&f.repo, &mut f.idx, &f.device);
    let still_marked = marker_path(&f.repo).exists();
    fs::set_permissions(&private, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(
        matches!(
            blocked,
            Err(CliError::Io { ref path, ref source })
                if path == &private && source.kind() == io::ErrorKind::PermissionDenied
        ),
        "expected PermissionDenied flushing changed parent {private:?}, got {blocked:?}"
    );
    assert!(still_marked, "marker must remain when barrier fails");

    let report = resume_report(&f.repo, &mut f.idx, &f.device)
        .unwrap()
        .unwrap();
    assert!(report.written.is_empty());
    assert!(!marker_path(&f.repo).exists());
}
