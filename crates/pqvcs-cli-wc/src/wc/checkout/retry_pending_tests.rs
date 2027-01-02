use std::fs;

use super::marker::{reset_retry_pending_record_scan_count, retry_pending_record_scan_count};
use super::tests::{current_flat, tree_of, with};
use super::{retry_pending_with_state, CheckoutReport, PathState, WcState};
use crate::wc::test_support::{file, go, read, root, setup, snap_changed as snap, write};

#[test]
fn retry_pending_with_state_short_circuits_when_has_pending_is_false() {
    let mut f = setup();
    write(&f, "a.txt", b"alpha");
    write(&f, "dir/b.txt", b"beta");
    assert!(snap(&mut f));

    let expected = WcState::load(&f.repo).unwrap();
    assert!(
        expected.has_extended_summary(),
        "clean snapshot should populate FLAG_EXTENDED_SUMMARY"
    );
    assert!(
        !expected.has_pending(),
        "clean snapshot should have FLAG_HAS_PENDING clear"
    );

    reset_retry_pending_record_scan_count();
    let (report, returned) = retry_pending_with_state(&f.repo, &mut f.idx, &f.device).unwrap();
    assert_eq!(
        retry_pending_record_scan_count(),
        0,
        "retry_pending_with_state must skip scanning old.records when has_pending() is false"
    );
    assert_eq!(report, CheckoutReport::default());
    let returned = returned.expect("retry_pending_with_state must return Some(old) for reuse");
    assert_eq!(returned.written_ms, expected.written_ms);
    assert_eq!(returned.base_tree, expected.base_tree);
    assert_eq!(returned.summary_flags, expected.summary_flags);
    assert_eq!(returned.records, expected.records);
}

#[allow(clippy::permissions_set_readonly_false)]
#[test]
fn retry_pending_with_state_retries_writes_and_removals_when_has_pending_is_set() {
    let mut f = setup();
    write(&f, "write_me.txt", b"old-write");
    write(&f, "remove_me.txt", b"old-remove");
    write(&f, "untouched.txt", b"keep");
    assert!(snap(&mut f));

    let write_path = root(&f).join("write_me.txt");
    let remove_path = root(&f).join("remove_me.txt");
    for path in [&write_path, &remove_path] {
        let mut perm = fs::metadata(path).unwrap().permissions();
        perm.set_readonly(true);
        fs::set_permissions(path, perm).unwrap();
    }

    let target = with(
        current_flat(&f),
        "write_me.txt",
        Some(file(&f, b"new-write")),
    );
    let target = with(target, "remove_me.txt", None);
    let to = tree_of(&f, &target);
    let first = go(&mut f, &to);
    assert!(
        first.pending.iter().any(|p| p == b"write_me.txt"),
        "expected write_me.txt pending, got {first:?}"
    );
    assert!(
        first.pending.iter().any(|p| p == b"remove_me.txt"),
        "expected remove_me.txt pending, got {first:?}"
    );

    let pending_state = WcState::load(&f.repo).unwrap();
    assert!(pending_state.has_extended_summary());
    assert!(pending_state.has_pending());

    for path in [&write_path, &remove_path] {
        let mut perm = fs::metadata(path).unwrap().permissions();
        perm.set_readonly(false);
        fs::set_permissions(path, perm).unwrap();
    }

    reset_retry_pending_record_scan_count();
    let (report, next) = retry_pending_with_state(&f.repo, &mut f.idx, &f.device).unwrap();
    assert_eq!(retry_pending_record_scan_count(), 1);
    assert_eq!(report.written, vec![b"write_me.txt".to_vec()]);
    assert_eq!(report.removed, vec![b"remove_me.txt".to_vec()]);
    assert!(report.pending.is_empty(), "{report:?}");

    let next = next.expect("retry_pending_with_state must return updated WcState");
    assert!(next.has_extended_summary());
    assert!(!next.has_pending());
    assert_eq!(
        read(&f, "write_me.txt").as_deref(),
        Some(b"new-write".as_slice())
    );
    assert!(!remove_path.exists());
    assert!(matches!(
        next.records
            .get(b"write_me.txt".as_slice())
            .map(|r| &r.state),
        Some(PathState::Normal(_))
    ));
    assert!(!next.records.contains_key(b"remove_me.txt".as_slice()));

    // A follow-up call now hits the O(1) short-circuit path.
    reset_retry_pending_record_scan_count();
    let (second_report, second_state) =
        retry_pending_with_state(&f.repo, &mut f.idx, &f.device).unwrap();
    assert_eq!(retry_pending_record_scan_count(), 0);
    assert_eq!(second_report, CheckoutReport::default());
    assert!(second_state.is_some());
}

#[allow(clippy::permissions_set_readonly_false)]
#[test]
fn retry_pending_with_state_falls_back_to_scan_without_extended_summary() {
    let mut f = setup();
    write(&f, "write_me.txt", b"old-write");
    write(&f, "remove_me.txt", b"old-remove");
    assert!(snap(&mut f));

    // Legacy state with no pending entries still falls back to scanning and returns Some(old).
    let mut legacy_clean = WcState::load(&f.repo).unwrap();
    let base_tree = legacy_clean.base_tree.clone();
    legacy_clean.set_base_tree(base_tree, 0);
    assert!(!legacy_clean.has_extended_summary());
    assert!(legacy_clean.has_pending());
    legacy_clean.save(&f.repo).unwrap();

    reset_retry_pending_record_scan_count();
    let (clean_report, clean_state) =
        retry_pending_with_state(&f.repo, &mut f.idx, &f.device).unwrap();
    assert_eq!(retry_pending_record_scan_count(), 1);
    assert_eq!(clean_report, CheckoutReport::default());
    assert_eq!(
        clean_state.expect("legacy clean state returned").records,
        legacy_clean.records
    );

    // Legacy state with pending write and pending removal still retries both.
    let write_path = root(&f).join("write_me.txt");
    let remove_path = root(&f).join("remove_me.txt");
    for path in [&write_path, &remove_path] {
        let mut perm = fs::metadata(path).unwrap().permissions();
        perm.set_readonly(true);
        fs::set_permissions(path, perm).unwrap();
    }

    let target = with(
        current_flat(&f),
        "write_me.txt",
        Some(file(&f, b"new-write")),
    );
    let target = with(target, "remove_me.txt", None);
    let to = tree_of(&f, &target);
    let first = go(&mut f, &to);
    assert!(first.pending.iter().any(|p| p == b"write_me.txt"));
    assert!(first.pending.iter().any(|p| p == b"remove_me.txt"));

    // Downgrade saved state to legacy summary_flags (FLAG_EXTENDED_SUMMARY absent).
    let mut legacy_pending = WcState::load(&f.repo).unwrap();
    let base_tree = legacy_pending.base_tree.clone();
    legacy_pending.set_base_tree(base_tree, 0);
    assert!(!legacy_pending.has_extended_summary());
    assert!(legacy_pending.has_pending());
    legacy_pending.save(&f.repo).unwrap();

    for path in [&write_path, &remove_path] {
        let mut perm = fs::metadata(path).unwrap().permissions();
        perm.set_readonly(false);
        fs::set_permissions(path, perm).unwrap();
    }

    reset_retry_pending_record_scan_count();
    let (report, next) = retry_pending_with_state(&f.repo, &mut f.idx, &f.device).unwrap();
    assert_eq!(retry_pending_record_scan_count(), 1);
    assert_eq!(report.written, vec![b"write_me.txt".to_vec()]);
    assert_eq!(report.removed, vec![b"remove_me.txt".to_vec()]);
    assert!(report.pending.is_empty(), "{report:?}");

    let next = next.expect("retry_pending_with_state must return updated WcState");
    assert_eq!(
        read(&f, "write_me.txt").as_deref(),
        Some(b"new-write".as_slice())
    );
    assert!(!remove_path.exists());
    assert!(matches!(
        next.records
            .get(b"write_me.txt".as_slice())
            .map(|r| &r.state),
        Some(PathState::Normal(_))
    ));
    assert!(!next.records.contains_key(b"remove_me.txt".as_slice()));
}
