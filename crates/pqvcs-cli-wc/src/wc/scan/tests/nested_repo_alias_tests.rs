use std::ffi::OsString;
use std::fs;
use std::path::Path;

use crate::wc::overlay::ScanOverlayStore;
use crate::wc::scan::helpers::{has_nested_repository, DirListingEntry};
use crate::wc::scan::verify::verify_wc_matches_state;

use super::{
    root, scan_revision_with_store_and_rules_configured, setup, snap, write, ExplicitView, Fixture,
    GitWcRules, RevisionScan, ScanTimestamp, Warning, WcState,
};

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
        crate::wc::tree::SnapshotRetention::FOR_STATUS,
        None,
        Some(workers),
        0,
    )
    .unwrap()
}

fn listing_entry(name: &[u8]) -> DirListingEntry {
    DirListingEntry {
        name: Some(name.to_vec()),
        os: OsString::from(String::from_utf8_lossy(name).into_owned()),
        file_type: None,
        #[cfg(windows)]
        metadata: None,
    }
}

#[test]
fn has_nested_repository_detects_all_repository_aliases() {
    let dummy_path = Path::new("/nonexistent/dir");
    let aliases: &[&[u8]] = &[
        b".ord",
        b".git",
        b".ORD",
        b".GIT",
        ".g\u{200C}it".as_bytes(),
        ".o\u{FEFF}rd".as_bytes(),
        ".g\u{0131}t".as_bytes(),
        b".git.",
        b".ord ",
        b".git:$DATA",
        b".ord.:stream",
        b"ORD~1",
        b"GIT~1",
    ];
    for &alias in aliases {
        let entries = [listing_entry(b"README.md"), listing_entry(alias)];
        assert!(
            has_nested_repository(dummy_path, &entries).unwrap(),
            "expected has_nested_repository to detect {:?}",
            String::from_utf8_lossy(alias)
        );
    }

    let ordinary = [
        listing_entry(b"README.md"),
        listing_entry(b".gitignore"),
        listing_entry(b".ordignore"),
        listing_entry(b"git"),
        listing_entry(b"ORD~"),
        DirListingEntry {
            name: None,
            os: OsString::from("unrepresentable"),
            file_type: None,
            #[cfg(windows)]
            metadata: None,
        },
    ];
    assert!(!has_nested_repository(dummy_path, &ordinary).unwrap());
}

#[test]
fn aliased_nested_repositories_are_protected_across_serial_parallel_and_verify() {
    #[cfg(unix)]
    let markers: &[(&str, &str)] = &[
        ("hfs_zwj", ".g\u{200C}it"),
        ("unicode_dotless_i", ".g\u{0131}t"),
        ("trailing_dot", ".git."),
        ("short_git", "GIT~1"),
        ("short_ord", "ORD~1"),
        ("upper_ord", ".ORD"),
        ("ntfs_stream", ".git:$DATA"),
    ];
    #[cfg(not(unix))]
    let markers: &[(&str, &str)] = &[
        ("hfs_zwj", ".g\u{200C}it"),
        ("unicode_dotless_i", ".g\u{0131}t"),
        ("short_git", "GIT~1"),
        ("short_ord", "ORD~1"),
        ("upper_ord", ".ORD"),
    ];

    let mut f = setup();
    for (dir, _) in markers {
        write(&f, &format!("{dir}/tracked.txt"), b"original");
    }
    write(&f, "plain/ok.txt", b"ok");
    let _ = snap(&mut f);

    // Load the persisted WcState before introducing aliased nested repo markers.
    let saved_state = WcState::load(&f.repo).unwrap();

    for (dir, marker) in markers {
        let dir_path = root(&f).join(dir);
        fs::write(dir_path.join(marker), b"marker").unwrap();
        // Modify the tracked file and add an untracked file inside each aliased
        // nested repository; neither change may be picked up by scans.
        fs::write(dir_path.join("tracked.txt"), b"mutated-inside-nested").unwrap();
        fs::write(dir_path.join("untracked.txt"), b"should-not-be-scanned").unwrap();
    }

    let serial = run_scan(&f, 1);
    let parallel = run_scan(&f, 4);

    assert_eq!(serial.changed, None);
    assert_eq!(serial.changed, parallel.changed);
    assert_eq!(serial.report.warnings, parallel.report.warnings);
    assert_eq!(serial.state.records, parallel.state.records);

    for (dir, marker) in markers {
        let expected_warning = Warning::NestedRepository {
            path: dir.as_bytes().to_vec(),
        };
        assert!(
            serial.report.warnings.contains(&expected_warning),
            "serial scan missed NestedRepository warning for {dir} ({marker:?}): {:?}",
            serial.report.warnings
        );
        let tracked_key = format!("{dir}/tracked.txt");
        let untracked_key = format!("{dir}/untracked.txt");
        let entries = serial
            .snapshot_tree
            .as_ref()
            .unwrap()
            .entries
            .as_ref()
            .unwrap();
        assert!(
            entries.get(tracked_key.as_bytes()).is_some(),
            "tracked entry {tracked_key} must be retained"
        );
        assert!(
            entries.get(untracked_key.as_bytes()).is_none(),
            "untracked entry {untracked_key} inside aliased nested repo must not be scanned"
        );
    }

    // Scan verification must also treat directories with aliased markers as
    // nested repositories and return Ok(false) (fall back to full scan).
    assert!(
        !verify_wc_matches_state(&f.repo, &saved_state, &GitWcRules::default()).unwrap(),
        "verify_wc_matches_state must return Ok(false) when aliased nested repo markers exist"
    );
}
