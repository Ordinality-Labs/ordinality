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
    for d in 1..=10 {
        if !prefix.is_empty() {
            prefix.push('/');
        }
        prefix.push_str(&format!("d{d}"));
        let p = format!("{prefix}/file{d}.txt");
        map = with(map, &p, Some(file(&f, format!("v1-{p}").as_bytes())));
        paths.push(p);
    }
    let v1 = tree_of(&f, &map);
    let from_init = record_restore(&mut f, &v1);
    checkout(&f.repo, &mut f.idx, &f.device, &from_init, &v1).unwrap();

    // Mutate all 10 files across 10 depths and restore back to v1.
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
        "expected 1 pre-rename + 1 post-rename syncfs barrier across 10 depths, got {calls}"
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

    // 1. Byte cap: 5 files of 100 bytes each across 5 depths with max_bytes = 128
    // should split into 3 pre-rename waves (2 + 2 + 1) + 1 dirty-dir barrier = 4 calls.
    {
        let mut f = setup();
        let mut map = current_flat(&f);
        let mut paths = Vec::new();
        let mut prefix = String::new();
        for d in 1..=5 {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(&format!("b{d}"));
            let p = format!("{prefix}/f{d}.bin");
            map = with(map, &p, Some(file(&f, &[b'a' + (d as u8); 100])));
            paths.push(p);
        }
        let to = tree_of(&f, &map);
        let from = record_restore(&mut f, &to);

        let _guard = WaveLimitsGuard;
        super::sync::syncfs_hook::reset();
        super::sync::syncfs_hook::set_wave_limits(Some((128, super::sync::SYNCFS_WAVE_MAX_FILES)));
        checkout(&f.repo, &mut f.idx, &f.device, &from, &to).unwrap();
        let calls = super::sync::syncfs_hook::take_count();
        assert_eq!(
            calls, 4,
            "expected 3 pre-rename waves (byte cap) + 1 dirty-dir barrier, got {calls}"
        );
        assert_no_temp_files(&root(&f));
        for (idx, p) in paths.iter().enumerate() {
            assert_eq!(read(&f, p).unwrap(), vec![b'a' + ((idx + 1) as u8); 100]);
        }
    }

    // 2. File-count cap: 7 small files across 7 depths with max_files = 3
    // should split into 3 pre-rename waves (3 + 3 + 1) + 1 dirty-dir barrier = 4 calls.
    {
        let mut f = setup();
        let mut map = current_flat(&f);
        let mut paths = Vec::new();
        let mut prefix = String::new();
        for d in 1..=7 {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(&format!("c{d}"));
            let p = format!("{prefix}/f{d}.txt");
            map = with(map, &p, Some(file(&f, format!("small-{d}").as_bytes())));
            paths.push(p);
        }
        let to = tree_of(&f, &map);
        let from = record_restore(&mut f, &to);

        let _guard = WaveLimitsGuard;
        super::sync::syncfs_hook::reset();
        super::sync::syncfs_hook::set_wave_limits(Some((super::sync::SYNCFS_WAVE_MAX_BYTES, 3)));
        checkout(&f.repo, &mut f.idx, &f.device, &from, &to).unwrap();
        let calls = super::sync::syncfs_hook::take_count();
        assert_eq!(
            calls, 4,
            "expected 3 pre-rename waves (file-count cap) + 1 dirty-dir barrier, got {calls}"
        );
        assert_no_temp_files(&root(&f));
        for (idx, p) in paths.iter().enumerate() {
            assert_eq!(
                read(&f, p).unwrap(),
                format!("small-{}", idx + 1).as_bytes()
            );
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
        for d in 1..=8 {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(&format!("k{d}"));
            let p = format!("{prefix}/item{d}.txt");
            map = with(map, &p, Some(file(&f, format!("payload-{d}").as_bytes())));
            reg_paths.push(p);
        }
        let to = tree_of(&f, &map);
        let from = record_restore(&mut f, &to);

        let _guard = WaveLimitsGuard;
        super::sync::syncfs_hook::reset();
        super::sync::syncfs_hook::set_wave_limits(Some((super::sync::SYNCFS_WAVE_MAX_BYTES, 4)));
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
            assert_eq!(
                read(&f, p).unwrap(),
                format!("payload-{}", idx + 1).as_bytes()
            );
        }
    }
}

#[test]
fn linux_syncfs_multi_device_barriers_without_per_file_fstat() {
    let mut f = setup();
    let wc_root = root(&f);
    fs::create_dir_all(wc_root.join("dev_a")).unwrap();
    fs::create_dir_all(wc_root.join("dev_b/sub")).unwrap();

    let e1 = file(&f, b"alpha-1");
    let e2 = file(&f, b"alpha-2");
    let e3 = file(&f, b"beta-1");
    let e4 = file(&f, b"beta-2");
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

    let writes = vec![
        (b"dev_a/f1.txt".to_vec(), e1),
        (b"dev_a/f2.txt".to_vec(), e2),
        (b"dev_b/sub/g1.txt".to_vec(), e3),
        (b"dev_b/sub/g2.txt".to_vec(), e4),
    ];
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
    assert_eq!(read(&f, "dev_a/f1.txt").unwrap(), b"alpha-1");
    assert_eq!(read(&f, "dev_a/f2.txt").unwrap(), b"alpha-2");
    assert_eq!(read(&f, "dev_b/sub/g1.txt").unwrap(), b"beta-1");
    assert_eq!(read(&f, "dev_b/sub/g2.txt").unwrap(), b"beta-2");
}

#[test]
fn linux_syncfs_flushes_wave_early_on_ancestor_conflict() {
    let mut f = setup();
    let wc_root = root(&f);
    let e_parent = file(&f, b"parent-file");
    let e_child = file(&f, b"child-file");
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

    let writes = vec![
        (b"pkg".to_vec(), e_parent),
        (b"PKG/child.txt".to_vec(), e_child),
    ];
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
