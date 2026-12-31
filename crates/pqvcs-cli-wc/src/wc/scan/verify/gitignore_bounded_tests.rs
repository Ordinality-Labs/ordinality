use std::fs;

use pqvcs_cli_core::ops::test_support::Fixture;
#[cfg(unix)]
use pqvcs_cli_core::ops::test_support::TestDir;
use pqvcs_cli_core::wc::{GitWcRules, MAX_EXCLUDE_FILE_BYTES};

use crate::wc::overlay::ScanOverlayStore;
use crate::wc::scan::input::{ExplicitView, ScanTimestamp};
use crate::wc::scan::{
    scan_revision_with_store_and_rules_configured, verify_wc_matches_state, RevisionScan, Warning,
};
use crate::wc::state::WcState;
use crate::wc::test_support::{root, setup, snap_report as snap, write};

const FIXED_CHANGE_TIME: u64 = 1_700_000_000_000;

fn run_scan(f: &Fixture, workers: usize) -> RevisionScan {
    let overlay = ScanOverlayStore::new(f.repo.store(), f.repo.config().hash);
    scan_revision_with_store_and_rules_configured(
        &f.repo,
        &f.idx,
        ExplicitView::LoadCurrent,
        &[],
        &[],
        &[],
        &overlay,
        ScanTimestamp::Explicit(FIXED_CHANGE_TIME),
        GitWcRules::default(),
        None,
        true,
        true,
        None,
        Some(workers),
        0,
    )
    .unwrap()
}

#[cfg(unix)]
#[test]
fn symlinked_gitignore_outside_repo_is_skipped_by_scans_and_verify() {
    let outside = TestDir::new();
    let external_rules = outside.0.join("external.gitignore");
    fs::write(&external_rules, b"secret.txt\n").unwrap();

    let mut f = setup();
    write(&f, "sub/secret.txt", b"must-not-be-ignored");
    std::os::unix::fs::symlink(&external_rules, root(&f).join("sub/.gitignore")).unwrap();

    let serial = run_scan(&f, 1);
    let parallel = run_scan(&f, 4);

    for (label, scan) in [("serial", &serial), ("parallel", &parallel)] {
        assert!(
            scan.report.warnings.is_empty(),
            "{label} scan emitted unexpected warnings: {:?}",
            scan.report.warnings
        );
        assert!(
            scan.state
                .records
                .contains_key(b"sub/secret.txt".as_slice()),
            "{label} scan must not apply rules from symlinked .gitignore outside repo"
        );
        assert!(
            scan.state
                .records
                .contains_key(b"sub/.gitignore".as_slice()),
            "{label} scan should record the symlink entry itself"
        );
    }

    std::thread::sleep(std::time::Duration::from_millis(5));
    let _ = snap(&mut f);
    let mut saved = WcState::load(&f.repo).unwrap();
    saved.written_ms = saved.written_ms.saturating_add(5_000);
    assert!(
        verify_wc_matches_state(&f.repo, &saved, &GitWcRules::default()).unwrap(),
        "verify_wc_matches_state must skip symlinked .gitignore without failing"
    );
}

#[cfg(unix)]
#[test]
fn fifo_gitignore_does_not_block_scans_or_verify() {
    let mut f = setup();
    write(&f, "sub/keep.txt", b"tracked");
    let _ = snap(&mut f);
    let saved = WcState::load(&f.repo).unwrap();

    pqvcs_cli_core::mkfifo_for_test(&root(&f).join("sub/.gitignore"), "0600");

    let serial = run_scan(&f, 1);
    let parallel = run_scan(&f, 4);

    for (label, scan) in [("serial", &serial), ("parallel", &parallel)] {
        assert!(
            !scan.report.warnings.iter().any(|w| matches!(
                w,
                Warning::Unreadable { path, .. } if path == b"sub"
            )),
            "{label} scan must treat FIFO .gitignore as non-regular, not unreadable: {:?}",
            scan.report.warnings
        );
        assert!(
            scan.state.records.contains_key(b"sub/keep.txt".as_slice()),
            "{label} scan must keep regular files alongside FIFO .gitignore"
        );
    }

    // Must complete without blocking on the FIFO.
    let _ = verify_wc_matches_state(&f.repo, &saved, &GitWcRules::default()).unwrap();
}

#[test]
fn oversized_gitignore_fails_closed_in_scans_and_verify() {
    let mut f = setup();
    write(&f, "sub/keep.txt", b"tracked");
    std::thread::sleep(std::time::Duration::from_millis(5));
    let _ = snap(&mut f);
    let mut saved = WcState::load(&f.repo).unwrap();
    saved.written_ms = saved.written_ms.saturating_add(5_000);
    assert!(
        verify_wc_matches_state(&f.repo, &saved, &GitWcRules::default()).unwrap(),
        "baseline working copy must verify clean before adding oversized .gitignore"
    );

    let gi_path = root(&f).join("sub/.gitignore");
    let file = fs::File::create(&gi_path).unwrap();
    file.set_len(MAX_EXCLUDE_FILE_BYTES.saturating_add(1))
        .unwrap();
    write(&f, "sub/untracked.txt", b"must-not-be-ingested");

    let serial = run_scan(&f, 1);
    let parallel = run_scan(&f, 4);

    for (label, scan) in [("serial", &serial), ("parallel", &parallel)] {
        assert!(
            scan.report.warnings.iter().any(|w| matches!(
                w,
                Warning::Unreadable { path, error }
                    if path == b"sub" && error.contains(".gitignore")
            )),
            "{label} scan must fail closed with Warning::Unreadable for oversized .gitignore: {:?}",
            scan.report.warnings
        );
        assert!(
            scan.state.records.contains_key(b"sub/keep.txt".as_slice()),
            "{label} scan must preserve previously tracked entries in unreadable dir"
        );
        assert!(
            !scan
                .state
                .records
                .contains_key(b"sub/untracked.txt".as_slice()),
            "{label} scan must not ingest untracked entries when .gitignore is oversized"
        );
    }

    assert!(
        !verify_wc_matches_state(&f.repo, &saved, &GitWcRules::default()).unwrap(),
        "verify_wc_matches_state must return Ok(false) when .gitignore exceeds MAX_EXCLUDE_FILE_BYTES"
    );
}
