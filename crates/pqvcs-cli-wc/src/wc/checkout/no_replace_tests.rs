//! Unit tests for the Step 4 no-replace rename fast path and lazy recheck batch.

use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::Change;
use pqvcs_kernel::store::ObjectStore;

use super::dir_cache::checkout_probe;
use super::no_replace::unsupported_no_replace_error;
use super::tests::{current_flat, tree_of, with};
use super::{checkout, fault, load_flat, Ctx, Disk, Point};
use crate::wc::state::WcState;
use crate::wc::test_support::{
    current_tree, file, read, record_restore, root, setup, snap_changed as snap, write,
};
use crate::wc::tree::TreeCache;

#[test]
fn new_files_use_no_replace_rename_fast_path_without_recheck() {
    let mut f = setup();
    write(&f, "existing.txt", b"existing");
    assert!(snap(&mut f));

    let mut map = current_flat(&f);
    map = with(map, "added_a.txt", Some(file(&f, b"alpha")));
    map = with(map, "sub/added_b.txt", Some(file(&f, b"beta")));
    map = with(map, "sub/deep/added_c.txt", Some(file(&f, b"gamma")));
    let to = tree_of(&f, &map);
    let from = record_restore(&mut f, &to);

    checkout_probe::reset();
    let report = checkout(&f.repo, &mut f.idx, &f.device, &from, &to).unwrap();

    assert_eq!(
        read(&f, "added_a.txt").as_deref(),
        Some(b"alpha".as_slice())
    );
    assert_eq!(
        read(&f, "sub/added_b.txt").as_deref(),
        Some(b"beta".as_slice())
    );
    assert_eq!(
        read(&f, "sub/deep/added_c.txt").as_deref(),
        Some(b"gamma".as_slice())
    );
    assert!(report.rescued.is_empty());
    assert_eq!(report.written.len(), 3);

    #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
    {
        let counts = checkout_probe::counts();
        assert_eq!(
            counts.no_replace_rename_hits, 3,
            "all 3 new files should commit via no-replace rename fast path: {counts:?}"
        );
        assert_eq!(counts.no_replace_rename_fallbacks, 0);
        assert_eq!(
            counts.recheck_inspects, 0,
            "absent write targets should skip recheck_attempt inspect: {counts:?}"
        );
        assert_eq!(
            counts.recheck_batch_allocs, 0,
            "no FsStoreBatch should be allocated during Step 4 for new files: {counts:?}"
        );
    }
}

#[test]
fn concurrent_file_at_before_replace_triggers_no_replace_fallback_and_rescues() {
    let mut f = setup();
    write(&f, "base.txt", b"base");
    assert!(snap(&mut f));

    let map = with(
        current_flat(&f),
        "race.txt",
        Some(file(&f, b"target-bytes")),
    );
    let to = tree_of(&f, &map);
    let from = record_restore(&mut f, &to);

    let race_abs = root(&f).join("race.txt");
    let before_replace_hits = Arc::new(AtomicUsize::new(0));
    let hits_for_hook = Arc::clone(&before_replace_hits);
    fault::set(move |p| {
        if *p == Point::BeforeReplace(b"race.txt".to_vec()) {
            let n = hits_for_hook.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                fs::write(&race_abs, b"concurrent-user-edit").unwrap();
            }
        }
        false
    });

    checkout_probe::reset();
    let res = checkout(&f.repo, &mut f.idx, &f.device, &from, &to);
    fault::clear();
    let report = res.unwrap();

    assert_eq!(
        before_replace_hits.load(Ordering::SeqCst),
        1,
        "Point::BeforeReplace must fire exactly once even after EEXIST fallback"
    );
    assert_eq!(
        read(&f, "race.txt").as_deref(),
        Some(b"target-bytes".as_slice())
    );
    assert_eq!(report.rescued.len(), 1, "concurrent file must be rescued");
    assert_eq!(report.rescues[0].paths, vec![b"race.txt".to_vec()]);

    let change = Change::decode(&f.repo.store().get(&report.rescued[0]).unwrap()).unwrap();
    let (_, rescued_flat) = load_flat(f.repo.store(), &change.tree).unwrap();
    let rescued_entry = rescued_flat.get(b"race.txt".as_slice()).unwrap();
    let rescued_bytes = read_file(f.repo.store(), &rescued_entry.target).unwrap();
    assert_eq!(rescued_bytes, b"concurrent-user-edit");

    #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
    {
        let counts = checkout_probe::counts();
        assert_eq!(counts.no_replace_rename_hits, 0);
        assert_eq!(counts.no_replace_rename_fallbacks, 1);
        assert_eq!(counts.recheck_inspects, 1);
        assert_eq!(counts.recheck_batch_allocs, 1);
    }
}

#[test]
fn recheck_attempt_absent_path_skips_batch_allocation_and_recognizes_unsupported_errors() {
    #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
    use rustix::io::Errno;

    let mut f = setup();
    let from = current_tree(&f);
    let old = WcState::load(&f.repo).unwrap();
    let cache = TreeCache::new(f.repo.store());
    let mut ctx = Ctx::new(
        &f.repo,
        &mut f.idx,
        &f.device,
        old,
        from.clone(),
        &from,
        &from,
        BTreeSet::new(),
        cache,
        false,
        None,
    )
    .unwrap();

    checkout_probe::reset();
    let disk = ctx.recheck_attempt(b"never_existed.txt", false).unwrap();
    let counts = checkout_probe::counts();
    assert_eq!(disk, Some(Disk::Absent));
    assert_eq!(counts.recheck_inspects, 1);
    assert_eq!(
        counts.recheck_batch_allocs, 0,
        "recheck_attempt on Disk::Absent must not allocate FsStoreBatch"
    );

    assert!(unsupported_no_replace_error(&io::Error::new(
        io::ErrorKind::Unsupported,
        "unsupported",
    )));
    #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
    {
        for errno in [Errno::INVAL, Errno::NOTSUP, Errno::OPNOTSUPP, Errno::NOSYS] {
            assert!(unsupported_no_replace_error(&io::Error::from(errno)));
        }
        assert!(!unsupported_no_replace_error(&io::Error::from(
            Errno::EXIST
        )));
    }
    assert!(!unsupported_no_replace_error(&io::Error::new(
        io::ErrorKind::AlreadyExists,
        "exists",
    )));
}
