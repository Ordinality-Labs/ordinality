use std::fs::{self, FileTimes};
use std::io::Read;
use std::os::windows::fs::FileTimesExt;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pqvcs_cli_core::windows_file_info::{regular_file_info_for_file, RegularFileInfoPathWatcher};

use crate::wc::overlay::ScanOverlayStore;
use crate::wc::scan::dir_fd::DirAnchor;
use crate::wc::scan::meta::{
    open_regular_file_with_metadata, post_read_file_fingerprint, LazyPath,
};
use crate::wc::scan::parallel::last_scan_bg_threads;
use crate::wc::state::{mtime_ns, WcFingerprint};
use crate::wc::tree::SnapshotRetention;

use super::{
    file_open_count, reset_file_open_count, root, scan_revision_with_store_and_rules_configured,
    setup, snap, state, write, ExplicitView, Fixture, GitWcRules, RevisionScan, ScanTimestamp,
};

const SETTLED_MTIME_SECS: u64 = 1_700_000_000;
const SETTLED_SCAN_MS: u64 = (SETTLED_MTIME_SECS + 60) * 1_000;

fn set_file_times(path: &Path, created: SystemTime, modified: SystemTime) {
    let times = FileTimes::new().set_created(created).set_modified(modified);
    fs::OpenOptions::new()
        .write(true)
        .open(path)
        .unwrap()
        .set_times(times)
        .unwrap();
}

fn scan_configured(f: &Fixture, workers: usize, min_entries: usize) -> RevisionScan {
    let overlay = ScanOverlayStore::new(f.repo.store(), f.repo.config().hash);
    scan_revision_with_store_and_rules_configured(
        &f.repo,
        &f.idx,
        ExplicitView::LoadCurrent,
        &[],
        &[],
        &[],
        &overlay,
        ScanTimestamp::Explicit(SETTLED_SCAN_MS),
        GitWcRules::default(),
        None,
        true,
        SnapshotRetention::FOR_STATUS,
        None,
        Some(workers),
        min_entries,
    )
    .unwrap()
}

#[test]
fn clean_windows_scan_skips_regular_file_info_for_path_in_sequential_and_parallel_modes() {
    let mut f = setup();
    let settled_time = UNIX_EPOCH + Duration::from_secs(SETTLED_MTIME_SECS);
    let paths = ["a.txt", "b.txt", "dir1/c.txt", "dir2/d.txt"];
    for rel in paths {
        write(&f, rel, format!("payload-{rel}").as_bytes());
        set_file_times(&root(&f).join(rel), settled_time, settled_time);
    }

    let r = snap(&mut f);
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);

    // Ensure `.ord/wc-state` is settled well past `FAST_PATH_MARGIN_NS` and holds
    // `WcFingerprint::Windows` records for every tracked file.
    let mut st = state(&f);
    st.written_ms = SETTLED_SCAN_MS;
    st.save(&f.repo).unwrap();
    let before_fps: Vec<(Vec<u8>, Option<WcFingerprint>)> = paths
        .iter()
        .map(|rel| {
            let fp = st.records.get(rel.as_bytes()).unwrap().fingerprint;
            assert!(
                matches!(fp, Some(WcFingerprint::Windows { .. })),
                "expected WcFingerprint::Windows for {rel}, got {fp:?}"
            );
            (rel.as_bytes().to_vec(), fp)
        })
        .collect();

    let watcher = RegularFileInfoPathWatcher::under(&root(&f));

    // Sequential scan: zero `regular_file_info_for_path` calls and zero file opens.
    watcher.reset();
    reset_file_open_count();
    let seq = scan_configured(&f, 1, usize::MAX);
    assert!(seq.changed.is_none());
    assert_eq!(
        watcher.count(),
        0,
        "clean sequential Windows scan must not call regular_file_info_for_path"
    );
    assert_eq!(file_open_count(), 0);
    for (path, expected_fp) in &before_fps {
        assert_eq!(
            seq.state.records.get(path.as_slice()).unwrap().fingerprint,
            *expected_fp,
            "clean sequential scan must preserve WcFingerprint::Windows"
        );
    }

    // Parallel scan: zero `regular_file_info_for_path` calls and zero file opens.
    watcher.reset();
    reset_file_open_count();
    let par = scan_configured(&f, 2, 1);
    assert!(
        last_scan_bg_threads() > 0,
        "expected parallel scan to spawn background workers"
    );
    assert!(par.changed.is_none());
    assert_eq!(
        watcher.count(),
        0,
        "clean parallel Windows scan must not call regular_file_info_for_path"
    );
    assert_eq!(file_open_count(), 0);
    for (path, expected_fp) in &before_fps {
        assert_eq!(
            par.state.records.get(path.as_slice()).unwrap().fingerprint,
            *expected_fp,
            "clean parallel scan must preserve WcFingerprint::Windows"
        );
    }
}

#[test]
fn windows_fast_path_rereads_when_creation_time_or_attributes_change_with_same_size_and_mtime() {
    let mut f = setup();
    let settled_time = UNIX_EPOCH + Duration::from_secs(SETTLED_MTIME_SECS);
    write(&f, "ctime.txt", b"aaaaaaaa");
    write(&f, "attrs.txt", b"cccccccc");
    set_file_times(&root(&f).join("ctime.txt"), settled_time, settled_time);
    set_file_times(&root(&f).join("attrs.txt"), settled_time, settled_time);

    let r = snap(&mut f);
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);

    let mut st = state(&f);
    st.written_ms = SETTLED_SCAN_MS;
    st.save(&f.repo).unwrap();
    let old_ctime_fp = st.records.get(b"ctime.txt".as_slice()).unwrap().fingerprint;
    let old_attrs_fp = st.records.get(b"attrs.txt".as_slice()).unwrap().fingerprint;

    // 1. Change content and creation_time while keeping identical size and mtime_ns.
    let ctime_path = root(&f).join("ctime.txt");
    let shifted_created = settled_time + Duration::from_secs(5);
    fs::write(&ctime_path, b"bbbbbbbb").unwrap();
    set_file_times(&ctime_path, shifted_created, settled_time);

    // Verify both sequential and parallel scanners fall back to re-reading.
    for (workers, min_entries) in [(1, usize::MAX), (2, 1)] {
        reset_file_open_count();
        let scan = scan_configured(&f, workers, min_entries);
        assert!(
            file_open_count() >= 1,
            "creation_time change must fall back to slow path (workers={workers})"
        );
        assert!(
            scan.changed.is_some(),
            "re-read must detect modified content when creation_time changed (workers={workers})"
        );
        let new_fp = scan
            .state
            .records
            .get(b"ctime.txt".as_slice())
            .unwrap()
            .fingerprint;
        assert_ne!(new_fp, old_ctime_fp);
        assert!(matches!(new_fp, Some(WcFingerprint::Windows { .. })));
    }

    // Persist the updated state for ctime.txt before testing file_attributes.
    let r = snap(&mut f);
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
    let mut st = state(&f);
    st.written_ms = SETTLED_SCAN_MS;
    st.save(&f.repo).unwrap();

    // 2. Toggle FILE_ATTRIBUTE_READONLY while keeping identical size and mtime_ns.
    let attrs_path = root(&f).join("attrs.txt");
    let mut perms = fs::metadata(&attrs_path).unwrap().permissions();
    perms.set_readonly(true);
    fs::set_permissions(&attrs_path, perms).unwrap();

    for (workers, min_entries) in [(1, usize::MAX), (2, 1)] {
        reset_file_open_count();
        let scan = scan_configured(&f, workers, min_entries);
        assert!(
            file_open_count() >= 1,
            "file_attributes change must fall back to slow path (workers={workers})"
        );
        let new_fp = scan
            .state
            .records
            .get(b"attrs.txt".as_slice())
            .unwrap()
            .fingerprint;
        assert_ne!(new_fp, old_attrs_fp);
        assert!(matches!(new_fp, Some(WcFingerprint::Windows { .. })));
    }

    // Clear readonly so temp directory cleanup succeeds cleanly.
    let mut perms = fs::metadata(&attrs_path).unwrap().permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    perms.set_readonly(false);
    fs::set_permissions(&attrs_path, perms).unwrap();
}

#[test]
fn post_read_file_fingerprint_queries_open_handle_without_reopening_path() {
    let f = setup();
    let original_path = root(&f).join("target.txt");
    let moved_path = root(&f).join("target-moved.txt");
    let payload = b"original-open-handle-bytes";
    fs::write(&original_path, payload).unwrap();

    let abs = LazyPath::Full(&original_path);
    let (mut file, open_meta) = open_regular_file_with_metadata(&abs, DirAnchor::none()).unwrap();
    let mut buf = Vec::new();
    file.read_to_end(&mut buf).unwrap();
    assert_eq!(buf, payload);

    let open_mtime = mtime_ns(&open_meta);
    let expected_fp = regular_file_info_for_file(&file)
        .unwrap()
        .expect("open handle must have WindowsFileInfo")
        .wc_fingerprint();

    let watcher = RegularFileInfoPathWatcher::under(&root(&f));

    // Replace the path on disk after open (rename out + write a different file).
    #[allow(clippy::disallowed_methods)]
    fs::rename(&original_path, &moved_path).unwrap();
    fs::write(
        &original_path,
        b"replacement-with-different-size-and-identity",
    )
    .unwrap();

    let fp = post_read_file_fingerprint(&file, &open_meta, buf.len() as u64, open_mtime);
    assert_eq!(
        fp,
        Some(expected_fp),
        "post_read_file_fingerprint must query the open handle rather than the replaced path"
    );
    assert_eq!(
        watcher.count(),
        0,
        "post_read_file_fingerprint must not call regular_file_info_for_path"
    );

    // Also verify after unlinking the moved path while the handle remains open.
    fs::remove_file(&moved_path).unwrap();
    let fp_unlinked = post_read_file_fingerprint(&file, &open_meta, buf.len() as u64, open_mtime);
    assert_eq!(fp_unlinked, Some(expected_fp));
    assert_eq!(watcher.count(), 0);
}
