use std::time::{Duration, UNIX_EPOCH};

use super::{
    windows_mtime_is_settled, FAST_PATH_MARGIN_NS, NANOS_PER_SEC, WINDOWS_SUBSECOND_MARGIN_NS,
};

#[test]
fn windows_mtime_settled_subsecond_uses_50ms_margin() {
    let mtime_ns = 1_700_000_000 * NANOS_PER_SEC + 123_456_700;
    let at_mtime = UNIX_EPOCH + Duration::from_nanos(mtime_ns);
    let just_under = UNIX_EPOCH + Duration::from_nanos(mtime_ns + WINDOWS_SUBSECOND_MARGIN_NS - 1);
    let at_margin = UNIX_EPOCH + Duration::from_nanos(mtime_ns + WINDOWS_SUBSECOND_MARGIN_NS);
    let well_after =
        UNIX_EPOCH + Duration::from_nanos(mtime_ns + WINDOWS_SUBSECOND_MARGIN_NS + 10_000_000);
    let before_mtime = UNIX_EPOCH + Duration::from_nanos(mtime_ns - 1);

    assert!(!windows_mtime_is_settled(mtime_ns, before_mtime));
    assert!(!windows_mtime_is_settled(mtime_ns, at_mtime));
    assert!(!windows_mtime_is_settled(mtime_ns, just_under));
    assert!(windows_mtime_is_settled(mtime_ns, at_margin));
    assert!(windows_mtime_is_settled(mtime_ns, well_after));
}

#[test]
fn windows_mtime_settled_whole_second_uses_coarse_2s_margin() {
    let mtime_ns = 1_700_000_000 * NANOS_PER_SEC;
    let after_50ms = UNIX_EPOCH + Duration::from_nanos(mtime_ns + WINDOWS_SUBSECOND_MARGIN_NS);
    let just_under = UNIX_EPOCH + Duration::from_nanos(mtime_ns + FAST_PATH_MARGIN_NS - 1);
    let at_margin = UNIX_EPOCH + Duration::from_nanos(mtime_ns + FAST_PATH_MARGIN_NS);
    let well_after =
        UNIX_EPOCH + Duration::from_nanos(mtime_ns + FAST_PATH_MARGIN_NS + NANOS_PER_SEC);

    assert!(!windows_mtime_is_settled(mtime_ns, after_50ms));
    assert!(!windows_mtime_is_settled(mtime_ns, just_under));
    assert!(windows_mtime_is_settled(mtime_ns, at_margin));
    assert!(windows_mtime_is_settled(mtime_ns, well_after));
}

#[test]
fn windows_mtime_settled_rejects_zero_pre_epoch_and_overflow() {
    let normal_capture = UNIX_EPOCH + Duration::from_secs(1_700_000_100);
    let normal_mtime_ns = 1_700_000_000 * NANOS_PER_SEC + 500;

    // Zero mtime (used for zero or pre-epoch FILETIME) is never settled.
    assert!(!windows_mtime_is_settled(0, normal_capture));
    // Pre-epoch or epoch capture_time is never settled.
    assert!(!windows_mtime_is_settled(normal_mtime_ns, UNIX_EPOCH));
    if let Some(pre_epoch) = UNIX_EPOCH.checked_sub(Duration::from_secs(10)) {
        assert!(!windows_mtime_is_settled(normal_mtime_ns, pre_epoch));
        assert!(!windows_mtime_is_settled(0, pre_epoch));
    }
    // Overflowing mtime_ns + margin is rejected rather than wrapping.
    assert!(!windows_mtime_is_settled(u64::MAX, normal_capture));
    assert!(!windows_mtime_is_settled(
        u64::MAX - WINDOWS_SUBSECOND_MARGIN_NS + 1,
        normal_capture
    ));
}

#[cfg(windows)]
#[test]
fn index_matches_under_lock_windows_single_open_settled_not_found_size_and_reparse() {
    use std::fs::{self, FileTimes};
    use std::os::windows::fs::FileTimesExt;
    use std::sync::atomic::{AtomicU64, Ordering};

    use pqvcs_cli_core::windows_file_info::RegularFileInfoPathWatcher;

    use super::{index_matches_under_lock, snapshot_index, take_lock_index_read_count};

    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let git_dir = pqvcs_cli_core::test_tmp::temp_root()
        .join(format!("ord-win-idx-lock-{}-{n}", std::process::id()));
    fs::create_dir_all(&git_dir).unwrap();
    struct DirGuard(std::path::PathBuf);
    impl Drop for DirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let _guard = DirGuard(git_dir.clone());

    let index_path = git_dir.join("index");
    let watcher = RegularFileInfoPathWatcher::under(&git_dir);

    // 1. NotFound: missing `.git/index` matches absent snapshot with 1 metadata open and 0 reads.
    let absent_snap = snapshot_index(&git_dir).unwrap();
    assert!(absent_snap.bytes.is_none());
    watcher.reset();
    let _ = take_lock_index_read_count();
    assert!(index_matches_under_lock(&git_dir, &absent_snap).unwrap());
    assert_eq!(watcher.count(), 1);
    assert_eq!(take_lock_index_read_count(), 0);

    // 2. Settled regular file: skips reading `.git/index` with 1 metadata open and 0 reads.
    fs::write(&index_path, b"DIRC-settled-payload").unwrap();
    let settled_time = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let times = FileTimes::new()
        .set_created(settled_time)
        .set_modified(settled_time);
    fs::OpenOptions::new()
        .write(true)
        .open(&index_path)
        .unwrap()
        .set_times(times)
        .unwrap();

    let settled_snap = snapshot_index(&git_dir).unwrap();
    assert!(settled_snap.metadata.is_some());
    watcher.reset();
    let _ = take_lock_index_read_count();
    assert!(index_matches_under_lock(&git_dir, &settled_snap).unwrap());
    assert_eq!(watcher.count(), 1);
    assert_eq!(take_lock_index_read_count(), 0);

    // Absent expected snapshot against an existing file short-circuits false with 1 open and 0 reads.
    watcher.reset();
    let _ = take_lock_index_read_count();
    assert!(!index_matches_under_lock(&git_dir, &absent_snap).unwrap());
    assert_eq!(watcher.count(), 1);
    assert_eq!(take_lock_index_read_count(), 0);

    // 3. Size mismatch: short-circuits false with 1 metadata open and 0 reads.
    fs::write(&index_path, b"DIRC-different-size-payload-longer").unwrap();
    watcher.reset();
    let _ = take_lock_index_read_count();
    assert!(!index_matches_under_lock(&git_dir, &settled_snap).unwrap());
    assert_eq!(watcher.count(), 1);
    assert_eq!(take_lock_index_read_count(), 0);

    // 4. Reparse point (file symlink): falls back to full read after 1 metadata open.
    fs::remove_file(&index_path).unwrap();
    let target = git_dir.join("index-target");
    fs::write(&target, b"DIRC-symlink-target").unwrap();
    if std::os::windows::fs::symlink_file(&target, &index_path).is_ok() {
        let link_snap = snapshot_index(&git_dir).unwrap();
        assert!(link_snap.metadata.is_none());
        watcher.reset();
        let _ = take_lock_index_read_count();
        assert!(index_matches_under_lock(&git_dir, &link_snap).unwrap());
        assert_eq!(watcher.count(), 1);
        assert_eq!(take_lock_index_read_count(), 1);
    }
}
