#![cfg(unix)]

use super::*;

fn file_latest_ns(path: &Path) -> u64 {
    use std::os::unix::fs::MetadataExt;
    let meta = fs::metadata(path).unwrap();
    let mtime = u64::try_from(meta.mtime()).unwrap() * 1_000_000_000
        + u64::try_from(meta.mtime_nsec()).unwrap();
    let ctime = u64::try_from(meta.ctime()).unwrap() * 1_000_000_000
        + u64::try_from(meta.ctime_nsec()).unwrap();
    mtime.max(ctime)
}

fn ensure_subsecond_mtime(path: &Path) {
    use std::os::unix::fs::MetadataExt;
    let meta = fs::metadata(path).unwrap();
    if meta.mtime_nsec() == 0 && meta.ctime_nsec() == 0 {
        let sec = u64::try_from(meta.mtime()).unwrap();
        let ts = std::time::UNIX_EPOCH + Duration::new(sec, 123_456);
        File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(ts)
            .unwrap();
    }
}

#[test]
fn non_racy_recheck_reuses_step3_read_while_racy_and_edited_files_reread() {
    let mut f = setup();
    let paths = [
        "a/b/c/f0.txt",
        "a/b/c/f1.txt",
        "a/b/c/f2.txt",
        "a/b/c/f3.txt",
    ];
    for p in paths {
        write(&f, p, b"v1-data");
        ensure_subsecond_mtime(&root(&f).join(p));
    }
    assert!(snap(&mut f));

    // Part 1: files within FINGERPRINT_FAST_PATH_MARGIN_NS (1 ms) of
    // max(mtime_ns, ctime_ns) are racy, so Step 4 must re-read every file
    // instead of reusing Step 3.
    let earliest_v1 = paths
        .iter()
        .map(|p| file_latest_ns(&root(&f).join(p)))
        .min()
        .unwrap();
    let mut map_v2 = current_flat(&f);
    for p in paths {
        map_v2 = with(map_v2, p, Some(file(&f, b"v2-data")));
    }
    let to_v2 = tree_of(&f, &map_v2);
    let r1 = {
        let _racy_clock = checkout_probe::set_now_ns_override(Some(
            earliest_v1 + crate::wc::state::FINGERPRINT_FAST_PATH_MARGIN_NS,
        ));
        checkout_probe::reset();
        go(&mut f, &to_v2)
    };
    let c1 = checkout_probe::counts();
    assert_eq!(r1.written.len(), 4);
    assert_eq!(
        c1.recheck_hits, 0,
        "racy files must not skip Step 4 re-read: {c1:?}"
    );
    assert_eq!(
        c1.file_reads, 8,
        "racy files must be read in both Step 3 and Step 4: {c1:?}"
    );

    // Part 2: once observed_ns is strictly past max(mtime_ns, ctime_ns) +
    // FINGERPRINT_FAST_PATH_MARGIN_NS (1 ms) — while still well below
    // FAST_PATH_MARGIN_NS (2 s) — Step 4 verifies the fstat fingerprint via
    // statat and reuses Step 3. Rewind wc-state written_ms so Step 3 reads
    // from disk rather than hitting the settled prepass.
    for p in paths {
        ensure_subsecond_mtime(&root(&f).join(p));
    }
    let mut state = WcState::load(&f.repo).unwrap();
    state.written_ms = 0;
    state.save(&f.repo).unwrap();

    let _clock = checkout_probe::set_now_ns_offset(
        crate::wc::state::FINGERPRINT_FAST_PATH_MARGIN_NS + 5_000_000,
    );
    let mut map_v3 = current_flat(&f);
    for p in paths {
        map_v3 = with(map_v3, p, Some(file(&f, b"v3-data")));
    }
    let to_v3 = tree_of(&f, &map_v3);
    checkout_probe::reset();
    let r2 = go(&mut f, &to_v3);
    let c2 = checkout_probe::counts();
    assert_eq!(r2.written.len(), 4);
    assert_eq!(
        c2.recheck_hits, 4,
        "non-racy sub-second files should reuse Step 3 reads after 1 ms: {c2:?}"
    );
    assert_eq!(
        c2.file_reads, 4,
        "non-racy files should be read only once (Step 3): {c2:?}"
    );

    // Part 3: even outside the 1 ms racy-clean window, a same-size same-mtime
    // rewrite at BeforeReplace updates ctime, forcing a re-read and rescue.
    for p in paths {
        ensure_subsecond_mtime(&root(&f).join(p));
    }
    let mut state = WcState::load(&f.repo).unwrap();
    state.written_ms = 0;
    state.save(&f.repo).unwrap();

    let mut map_v4 = current_flat(&f);
    for p in paths {
        map_v4 = with(map_v4, p, Some(file(&f, b"v4-data")));
    }
    let to_v4 = tree_of(&f, &map_v4);
    let target = root(&f).join("a/b/c/f1.txt");
    fault::set(move |p| {
        use std::os::unix::fs::MetadataExt;
        if *p == Point::BeforeReplace(b"a/b/c/f1.txt".to_vec()) {
            let before = fs::metadata(&target).unwrap();
            let time = before.modified().unwrap();
            let before_ctime = (before.ctime(), before.ctime_nsec());
            fs::write(&target, b"late-ed").unwrap();
            let file = File::options().write(true).open(&target).unwrap();
            file.set_modified(time).unwrap();
            // On Linux filesystems with coarse kernel timestamp ticks (1–4 ms),
            // Part 2 and Part 3 can execute in the same tick; re-apply
            // set_modified until the real filesystem ctime advances.
            let deadline = std::time::Instant::now() + Duration::from_secs(1);
            while std::time::Instant::now() < deadline {
                let after = fs::metadata(&target).unwrap();
                if (after.ctime(), after.ctime_nsec()) != before_ctime {
                    break;
                }
                std::thread::yield_now();
                file.set_modified(time).unwrap();
            }
        }
        false
    });
    checkout_probe::reset();
    let r3 = go(&mut f, &to_v4);
    fault::clear();
    let c3 = checkout_probe::counts();
    assert_eq!(r3.written.len(), 4);
    assert_eq!(r3.rescues.len(), 1, "late edit must be rescued: {r3:?}");
    assert_eq!(
        content_in(&f, &r3.rescues[0].revision, "a/b/c/f1.txt").unwrap(),
        b"late-ed"
    );
    assert_eq!(
        c3.recheck_hits, 3,
        "unchanged siblings reuse Step 3 while edited file forces re-read: {c3:?}"
    );
    assert_eq!(
        c3.file_reads, 5,
        "4 Step 3 reads + 1 forced Step 4 re-read for the edited file: {c3:?}"
    );
}

#[test]
fn settled_prepass_skips_step3_read_and_falls_back_on_racy_or_modified_or_missing_object() {
    let mut f = setup();
    let initial_files = [
        ("a.txt", b"alpha-01".as_slice()),
        ("b.txt", b"bravo-02".as_slice()),
        ("c.txt", b"charl-03".as_slice()),
        ("d.txt", b"delta-04".as_slice()),
        ("e.txt", b"echoo-05".as_slice()),
        ("f.txt", b"foxtr-06".as_slice()),
    ];
    for (p, data) in initial_files {
        write(&f, p, data);
        ensure_subsecond_mtime(&root(&f).join(p));
    }
    // Let files settle past FINGERPRINT_FAST_PATH_MARGIN_NS (1 ms) — well
    // below FAST_PATH_MARGIN_NS (2 s) — then snapshot (like `ord status`) so
    // `.ord/wc-state` records settled sub-second Unix fingerprints.
    std::thread::sleep(Duration::from_millis(25));
    assert!(snap(&mut f));

    // Part 1: Settled sub-second regular files with matching wc-state
    // fingerprints and present store objects skip Step 3 disk reads AND reuse
    // Step 3 in Step 4 after 1 ms.
    let mut map1 = current_flat(&f);
    map1 = with(map1, "a.txt", Some(file(&f, b"alpha-v2")));
    map1 = with(map1, "b.txt", Some(file(&f, b"bravo-v2")));
    let to1 = tree_of(&f, &map1);
    checkout_probe::reset();
    let r1 = go(&mut f, &to1);
    let c1 = checkout_probe::counts();
    assert_eq!(r1.written.len(), 2);
    assert!(r1.rescues.is_empty());
    assert_eq!(
        c1.settled_prepass_hits, 2,
        "settled files should hit Step 3 fast path: {c1:?}"
    );
    assert_eq!(
        c1.recheck_hits, 2,
        "settled files should also reuse Step 3 in Step 4: {c1:?}"
    );
    assert_eq!(
        c1.file_reads, 0,
        "settled files should require zero working-copy file reads: {c1:?}"
    );
    assert_eq!(read(&f, "a.txt").unwrap(), b"alpha-v2");
    assert_eq!(read(&f, "b.txt").unwrap(), b"bravo-v2");

    // Part 2: A file within FINGERPRINT_FAST_PATH_MARGIN_NS (1 ms) of
    // max(mtime_ns, ctime_ns) is racy, so it must fall back to full disk reads
    // in Step 3 and Step 4.
    let a_latest = file_latest_ns(&root(&f).join("a.txt"));
    let mut map2 = current_flat(&f);
    map2 = with(map2, "a.txt", Some(file(&f, b"alpha-v3")));
    let to2 = tree_of(&f, &map2);
    let r2 = {
        let _racy_clock = checkout_probe::set_now_ns_override(Some(
            a_latest + crate::wc::state::FINGERPRINT_FAST_PATH_MARGIN_NS,
        ));
        checkout_probe::reset();
        go(&mut f, &to2)
    };
    let c2 = checkout_probe::counts();
    assert_eq!(r2.written.len(), 1);
    assert_eq!(
        c2.settled_prepass_hits, 0,
        "racy file must not hit Step 3 settled fast path: {c2:?}"
    );
    assert_eq!(
        c2.file_reads, 2,
        "racy file must be read in both Step 3 and Step 4: {c2:?}"
    );

    // Part 3: Modified content with preserved mtime_ns and size still updates
    // ctime_ns on Unix, forcing Step 3 fallback and rescue.
    let c_path = root(&f).join("c.txt");
    let c_mtime = fs::metadata(&c_path).unwrap().modified().unwrap();
    fs::write(&c_path, b"MODIF-03").unwrap();
    File::options()
        .write(true)
        .open(&c_path)
        .unwrap()
        .set_modified(c_mtime)
        .unwrap();
    let mut map3 = current_flat(&f);
    map3 = with(map3, "c.txt", Some(file(&f, b"charl-v2")));
    let to3 = tree_of(&f, &map3);
    checkout_probe::reset();
    let r3 = go(&mut f, &to3);
    let c3 = checkout_probe::counts();
    assert_eq!(c3.settled_prepass_hits, 0);
    assert!(c3.file_reads >= 1);
    assert_eq!(
        r3.rescues.len(),
        1,
        "modified c.txt must be rescued: {r3:?}"
    );
    assert_eq!(
        content_in(&f, &r3.rescues[0].revision, "c.txt").unwrap(),
        b"MODIF-03"
    );

    // Part 4: Changed inode (atomic rename replacement with same size & mtime)
    // must miss Step 3 settled fast path and rescue the replacement bytes.
    let d_path = root(&f).join("d.txt");
    let d_mtime = fs::metadata(&d_path).unwrap().modified().unwrap();
    let d_tmp = root(&f).join(".tmp-replace-d");
    fs::write(&d_tmp, b"INODE-04").unwrap();
    File::options()
        .write(true)
        .open(&d_tmp)
        .unwrap()
        .set_modified(d_mtime)
        .unwrap();
    #[allow(clippy::disallowed_methods)]
    fs::rename(&d_tmp, &d_path).unwrap();
    let mut map4 = current_flat(&f);
    map4 = with(map4, "d.txt", Some(file(&f, b"delta-v2")));
    let to4 = tree_of(&f, &map4);
    checkout_probe::reset();
    let r4 = go(&mut f, &to4);
    let c4 = checkout_probe::counts();
    assert_eq!(c4.settled_prepass_hits, 0);
    assert!(c4.file_reads >= 1);
    assert_eq!(
        r4.rescues.len(),
        1,
        "replaced-inode d.txt must be rescued: {r4:?}"
    );
    assert_eq!(
        content_in(&f, &r4.rescues[0].revision, "d.txt").unwrap(),
        b"INODE-04"
    );

    // Part 5: Missing store object forces Step 3 fallback even when the disk
    // fingerprint is settled and unchanged, re-storing the missing blob.
    let old_e_id = WcState::load(&f.repo)
        .unwrap()
        .records
        .get(b"e.txt".as_slice())
        .unwrap()
        .state
        .disk_content()
        .unwrap()
        .clone();
    let digest_hex = hex::encode(old_e_id.digest());
    let obj_path = f
        .repo
        .dir()
        .join("objects")
        .join(old_e_id.alg().name())
        .join(&digest_hex[..2])
        .join(&digest_hex[2..]);
    assert!(obj_path.exists(), "expected object file at {obj_path:?}");
    fs::remove_file(&obj_path).unwrap();
    assert!(!f.repo.store().contains(&old_e_id).unwrap());

    let mut map5 = current_flat(&f);
    map5 = with(map5, "e.txt", Some(file(&f, b"echoo-v2")));
    let to5 = tree_of(&f, &map5);
    checkout_probe::reset();
    let r5 = go(&mut f, &to5);
    let c5 = checkout_probe::counts();
    assert_eq!(r5.written.len(), 1);
    assert_eq!(
        c5.settled_prepass_hits, 0,
        "missing store object must disable Step 3 fast path: {c5:?}"
    );
    assert!(c5.file_reads >= 1);
    assert!(
        f.repo.store().contains(&old_e_id).unwrap(),
        "fallback Step 3 read must re-store the missing object before replacing e.txt"
    );

    // Part 6: Older wc-state record without fingerprint metadata falls back to
    // reading from disk in Step 3.
    let mut state = WcState::load(&f.repo).unwrap();
    state
        .records
        .get_mut(b"f.txt".as_slice())
        .unwrap()
        .fingerprint = None;
    state.save(&f.repo).unwrap();

    let mut map6 = current_flat(&f);
    map6 = with(map6, "f.txt", Some(file(&f, b"foxtr-v2")));
    let to6 = tree_of(&f, &map6);
    checkout_probe::reset();
    let r6 = go(&mut f, &to6);
    let c6 = checkout_probe::counts();
    assert_eq!(r6.written.len(), 1);
    assert_eq!(c6.settled_prepass_hits, 0);
    assert_eq!(
        c6.file_reads, 1,
        "record without fingerprint must read in Step 3 (and reuse in Step 4): {c6:?}"
    );
}

#[test]
fn coarse_whole_second_unix_timestamps_enforce_two_second_margin_in_prepasses() {
    use std::ffi::OsStr;
    use std::os::fd::AsFd;

    let mut f = setup();
    write(&f, "coarse.txt", b"coarse-v1");
    assert!(snap(&mut f));

    let mut old = WcState::load(&f.repo).unwrap();
    let rec = old.records.get_mut(b"coarse.txt".as_slice()).unwrap();
    let (dev, ino, mode) = match rec.fingerprint {
        Some(WcFingerprint::Unix { dev, ino, mode, .. }) => (dev, ino, mode),
        other => panic!("expected Unix fingerprint, got {other:?}"),
    };
    let disk_id = rec.state.disk_content().unwrap().clone();
    rec.mtime_ns = 10_000_000_000;
    rec.fingerprint = Some(WcFingerprint::Unix {
        dev,
        ino,
        ctime_ns: 10_000_000_000,
        mode,
    });

    // Step 3 (try_settled_prepass): coarse whole-second timestamps must enforce
    // FAST_PATH_MARGIN_NS (2 s) rather than the 1 ms sub-second margin.
    let root_dir = File::open(root(&f)).unwrap();
    let mut prepass_files = HashMap::new();
    for (written_ms, observed_ns) in [
        // 1 s past 10 s: well past 1 ms, still within 2 s.
        (11_000, 11_000_000_000),
        // Exactly at 10 s + 2 s boundary: not strictly greater than threshold.
        (12_000, 12_000_000_000),
    ] {
        old.written_ms = written_ms;
        checkout_probe::reset();
        let res = Ctx::try_settled_prepass(
            &f.repo,
            None,
            &old,
            observed_ns,
            &mut prepass_files,
            root_dir.as_fd(),
            OsStr::new("coarse.txt"),
            b"coarse.txt",
        )
        .unwrap();
        assert!(
            res.is_none(),
            "coarse whole-second record must miss try_settled_prepass at written_ms={written_ms}, observed_ns={observed_ns}"
        );
        assert_eq!(checkout_probe::counts().settled_prepass_hits, 0);
        assert!(prepass_files.is_empty());
    }

    // Step 3 also anchors the threshold to max(mtime_ns, ctime_ns): a sub-second
    // mtime_ns newer than ctime_ns must not settle when observed_ns is only past
    // ctime_ns + 1 ms.
    let rec = old.records.get_mut(b"coarse.txt".as_slice()).unwrap();
    rec.mtime_ns = 10_500_500_000;
    rec.fingerprint = Some(WcFingerprint::Unix {
        dev,
        ino,
        ctime_ns: 10_000_500_000,
        mode,
    });
    old.written_ms = 10_100;
    let res = Ctx::try_settled_prepass(
        &f.repo,
        None,
        &old,
        10_100_000_000,
        &mut prepass_files,
        root_dir.as_fd(),
        OsStr::new("coarse.txt"),
        b"coarse.txt",
    )
    .unwrap();
    assert!(
        res.is_none(),
        "try_settled_prepass must use max(mtime_ns, ctime_ns), not ctime_ns alone"
    );

    // Step 4 (try_reuse_prepass): coarse whole-second timestamps must also
    // enforce FAST_PATH_MARGIN_NS (2 s) and anchor to max(mtime_ns, ctime_ns).
    let tree = current_tree(&f);
    let view = View::decode(&f.repo.store().get(f.idx.current_view().unwrap()).unwrap()).unwrap();
    let cache = TreeCache::new(f.repo.store());
    let mut ctx = Ctx::new(
        &f.repo,
        &mut f.idx,
        &f.device,
        old,
        view.working_copy,
        &tree,
        &tree,
        BTreeSet::new(),
        cache,
        false,
        None,
    )
    .unwrap();
    ctx.known.insert(b"coarse.txt".to_vec(), disk_id.clone());

    let dummy_disk = Disk::File {
        stat: Stat {
            kind: 1,
            len: 9,
            mtime: 10_000_000_000,
            readonly: false,
        },
        content: Some(disk_id),
        exec: false,
    };

    for (mtime_ns, ctime_ns, observed_ns, label) in [
        (
            10_000_000_000,
            10_000_000_000,
            11_000_000_000,
            "coarse whole-second within 2 s (1 s elapsed)",
        ),
        (
            10_000_000_000,
            10_000_000_000,
            12_000_000_000,
            "coarse whole-second at exact 2 s boundary",
        ),
        (
            10_500_500_000,
            10_000_500_000,
            10_100_000_000,
            "sub-second mtime_ns > ctime_ns within mtime_ns + 1 ms",
        ),
    ] {
        ctx.prepass_files.insert(
            b"coarse.txt".to_vec(),
            dir_cache::PrepassFile {
                fingerprint: dir_cache::FileFingerprint {
                    dev,
                    ino,
                    size: 9,
                    mtime_ns,
                    ctime_ns,
                    mode,
                },
                observed_ns,
                disk: dummy_disk.clone(),
            },
        );
        checkout_probe::reset();
        let res = ctx.try_reuse_prepass(b"coarse.txt").unwrap();
        assert!(res.is_none(), "try_reuse_prepass must reject: {label}");
        assert_eq!(checkout_probe::counts().recheck_hits, 0);
    }
}

#[cfg(unix)]
#[test]
fn content_with_store_refuses_symlink_without_storing_target_bytes() {
    use std::os::unix::fs::symlink;

    use pqvcs_kernel::store::MemoryStore;

    let mut f = setup();
    let outside = setup();
    let secret_bytes = b"outside-working-copy-secret-payload";
    let secret_path = root(&outside).join("secret.txt");
    fs::write(&secret_path, secret_bytes).unwrap();

    write(&f, "tracked.txt", b"original-tracked-bytes");
    assert!(snap(&mut f));
    write(&f, "untracked.txt", b"original-untracked-bytes");

    let old = WcState::load(&f.repo).unwrap();
    let recorded_id = old
        .records
        .get(b"tracked.txt".as_slice())
        .and_then(|r| r.state.disk_content())
        .cloned()
        .expect("tracked.txt must have recorded content");

    let tracked_abs = root(&f).join("tracked.txt");
    let untracked_abs = root(&f).join("untracked.txt");
    let tracked_meta = fs::symlink_metadata(&tracked_abs).unwrap();
    let untracked_meta = fs::symlink_metadata(&untracked_abs).unwrap();

    // Simulate a TOCTOU swap: both paths were regular files when metadata was
    // captured, then replaced by symlinks to a file outside the working copy.
    fs::remove_file(&tracked_abs).unwrap();
    symlink(&secret_path, &tracked_abs).unwrap();
    fs::remove_file(&untracked_abs).unwrap();
    symlink(&secret_path, &untracked_abs).unwrap();

    let alg = f.repo.config().hash;
    let params = ChunkerParams::default();
    let secret_id = store_file(&MemoryStore::new(alg), alg, secret_bytes, &params).unwrap();

    let tree = current_tree(&f);
    let view = View::decode(&f.repo.store().get(f.idx.current_view().unwrap()).unwrap()).unwrap();
    let cache = TreeCache::new(f.repo.store());
    let ctx = Ctx::new(
        &f.repo,
        &mut f.idx,
        &f.device,
        old,
        view.working_copy,
        &tree,
        &tree,
        BTreeSet::new(),
        cache,
        false,
        None,
    )
    .unwrap();

    let probe_store = MemoryStore::new(alg);
    let untracked_res = ctx
        .content_with_store(
            &probe_store,
            b"untracked.txt",
            &untracked_abs,
            &untracked_meta,
            false,
        )
        .unwrap();
    assert_eq!(
        untracked_res, None,
        "untracked path swapped to symlink must not read target bytes"
    );
    assert!(
        !probe_store.contains(&secret_id).unwrap(),
        "symlink target bytes must never be stored"
    );

    let tracked_res = ctx
        .content_with_store(
            &probe_store,
            b"tracked.txt",
            &tracked_abs,
            &tracked_meta,
            false,
        )
        .unwrap();
    assert_eq!(
        tracked_res,
        Some(recorded_id),
        "tracked path swapped to symlink must fall back to recorded_content_in instead of reading target"
    );
    assert!(
        !probe_store.contains(&secret_id).unwrap(),
        "symlink target bytes must never be stored for tracked paths either"
    );
}

#[test]
fn prepass_metadata_reused_for_done_and_pending_files_on_unix() {
    use std::os::unix::fs::PermissionsExt;

    let mut f = setup();
    // Part 1: Action::Done on untouched regular files reuses Step 3 fstat metadata.
    write(&f, "done_a.txt", b"already-matching-a");
    write(&f, "done_b.txt", b"already-matching-b");
    let mut map1 = current_flat(&f);
    map1 = with(map1, "done_a.txt", Some(file(&f, b"already-matching-a")));
    map1 = with(map1, "done_b.txt", Some(file(&f, b"already-matching-b")));
    let to1 = tree_of(&f, &map1);

    checkout_probe::reset();
    let r1 = go(&mut f, &to1);
    let c1 = checkout_probe::counts();
    assert!(r1.written.is_empty(), "expected Action::Done: {r1:?}");
    assert_eq!(
        c1.unix_set_record_captured_hits, 2,
        "Action::Done regular files must reuse captured prepass metadata: {c1:?}"
    );
    assert_eq!(
        c1.unix_set_record_stats, 0,
        "Action::Done regular files must not re-stat in set_record: {c1:?}"
    );
    let state1 = WcState::load(&f.repo).unwrap();
    for name in ["done_a.txt", "done_b.txt"] {
        let rec = state1.records.get(name.as_bytes()).unwrap();
        let meta = fs::symlink_metadata(root(&f).join(name)).unwrap();
        assert_eq!(rec.size, meta.len());
        assert_eq!(rec.mtime_ns, crate::wc::state::mtime_ns(&meta));
        assert_eq!(
            rec.fingerprint,
            crate::wc::state::fingerprint_of_metadata(&meta)
        );
    }

    // Part 2: READ_ONLY regular file left pending in Step 4 reuses prepass metadata.
    write(&f, "ro.txt", b"readonly-v1");
    assert!(snap(&mut f));
    let ro_path = root(&f).join("ro.txt");
    fs::set_permissions(&ro_path, fs::Permissions::from_mode(0o444)).unwrap();

    let mut map2 = current_flat(&f);
    map2 = with(map2, "ro.txt", Some(file(&f, b"readonly-v2")));
    let to2 = tree_of(&f, &map2);

    checkout_probe::reset();
    let r2 = go(&mut f, &to2);
    let c2 = checkout_probe::counts();
    let state2 = WcState::load(&f.repo).unwrap();
    let ro_meta = fs::symlink_metadata(&ro_path).unwrap();
    fs::set_permissions(&ro_path, fs::Permissions::from_mode(0o644)).unwrap();

    assert_eq!(r2.pending, vec![b"ro.txt".to_vec()]);
    assert_eq!(
        c2.unix_set_record_captured_hits, 1,
        "READ_ONLY pending regular file must reuse captured prepass metadata: {c2:?}"
    );
    assert_eq!(
        c2.unix_set_record_stats, 0,
        "READ_ONLY pending regular file must not re-stat in set_record: {c2:?}"
    );
    let ro_rec = state2.records.get(b"ro.txt".as_slice()).unwrap();
    assert!(matches!(
        &ro_rec.state,
        PathState::Pending { reason, .. } if reason == state::reason::READ_ONLY
    ));
    assert_eq!(ro_rec.size, ro_meta.len());
    assert_eq!(ro_rec.mtime_ns, crate::wc::state::mtime_ns(&ro_meta));
    assert_eq!(
        ro_rec.fingerprint,
        crate::wc::state::fingerprint_of_metadata(&ro_meta)
    );
}

#[test]
fn prepass_metadata_falls_back_for_symlinks_and_invalidates_stale_entries_on_unix() {
    use std::os::unix::fs::symlink;

    let mut f = setup();
    // Part 1: Symlink Action::Done falls back to statat with fingerprint = None.
    symlink("target.txt", root(&f).join("link.txt")).unwrap();
    let sym_entry = Entry {
        kind: EntryKind::Symlink,
        target: blob(&f, b"target.txt"),
    };
    let mut map = current_flat(&f);
    map = with(map, "link.txt", Some(sym_entry));
    let to = tree_of(&f, &map);

    checkout_probe::reset();
    let r = go(&mut f, &to);
    let c = checkout_probe::counts();
    assert!(r.written.is_empty(), "expected symlink Action::Done: {r:?}");
    assert_eq!(
        c.unix_set_record_captured_hits, 0,
        "symlinks must not report captured regular-file metadata hits: {c:?}"
    );
    assert_eq!(
        c.unix_set_record_stats, 1,
        "symlinks must fall back to statat in set_record: {c:?}"
    );
    let state = WcState::load(&f.repo).unwrap();
    let link_rec = state.records.get(b"link.txt".as_slice()).unwrap();
    let link_meta = fs::symlink_metadata(root(&f).join("link.txt")).unwrap();
    assert_eq!(link_rec.size, link_meta.len());
    assert_eq!(link_rec.mtime_ns, crate::wc::state::mtime_ns(&link_meta));
    assert_eq!(link_rec.fingerprint, None);

    // Part 2: Regular file swapped to a symlink before re-inspection invalidates
    // its stale prepass_files entry so Ctx::pending never writes stale metadata.
    write(&f, "swap.txt", b"regular-before-swap");
    assert!(snap(&mut f));
    let swap_abs = root(&f).join("swap.txt");
    let old = WcState::load(&f.repo).unwrap();
    let tree = current_tree(&f);
    let view = View::decode(&f.repo.store().get(f.idx.current_view().unwrap()).unwrap()).unwrap();
    let cache = TreeCache::new(f.repo.store());
    let mut ctx = Ctx::new(
        &f.repo,
        &mut f.idx,
        &f.device,
        old,
        view.working_copy,
        &tree,
        &tree,
        BTreeSet::new(),
        cache,
        false,
        None,
    )
    .unwrap();

    let initial = ctx.inspect(b"swap.txt", true).unwrap();
    assert!(matches!(initial, Disk::File { .. }));
    assert!(ctx.prepass_files.contains_key(b"swap.txt".as_slice()));

    fs::remove_file(&swap_abs).unwrap();
    symlink("elsewhere.txt", &swap_abs).unwrap();

    let rechecked = ctx.recheck_attempt(b"swap.txt", true).unwrap();
    assert!(matches!(rechecked, Some(Disk::Link { .. })));
    assert!(
        !ctx.prepass_files.contains_key(b"swap.txt".as_slice()),
        "re-inspecting a non-regular entry must invalidate stale prepass_files"
    );

    checkout_probe::reset();
    ctx.pending(b"swap.txt", None, state::reason::IN_USE);
    let c_swap = checkout_probe::counts();
    assert_eq!(c_swap.unix_set_record_captured_hits, 0);
    assert_eq!(c_swap.unix_set_record_stats, 1);
    let swap_rec = ctx.next_record(b"swap.txt").unwrap();
    assert_eq!(swap_rec.fingerprint, None);
}
