use std::ffi::OsString;
use std::fs;
use std::path::Path;

use pqvcs_cli_core::repo::{LockMode, Repo};

use crate::wc::overlay::ScanOverlayStore;
use crate::wc::portable::{NameFolding, Normalization};
use crate::wc::scan::helpers::{has_nested_repository, is_skipped_metadata_entry, DirListingEntry};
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
        true,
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
        let entries = &serial.snapshot_tree.as_ref().unwrap().entries;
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
        !verify_wc_matches_state(&f.repo, &saved_state, &verify_rules()).unwrap(),
        "verify_wc_matches_state must return Ok(false) when aliased nested repo markers exist"
    );
}

fn set_case_insensitive(f: Fixture, enabled: bool) -> Fixture {
    let Fixture {
        _dir,
        repo,
        idx,
        device,
    } = f;
    let root_path = repo.root().to_path_buf();
    drop(repo);
    let config_path = root_path.join(".ord/config");
    let text = fs::read_to_string(&config_path).unwrap();
    let target = if enabled {
        "case_insensitive = true"
    } else {
        "case_insensitive = false"
    };
    let updated = if text.contains("case_insensitive = false") {
        text.replace("case_insensitive = false", target)
    } else if text.contains("case_insensitive = true") {
        text.replace("case_insensitive = true", target)
    } else {
        panic!("expected case_insensitive setting in .ord/config:\n{text}");
    };
    fs::write(&config_path, updated).unwrap();
    let repo = Repo::open(&root_path, LockMode::Write).unwrap();
    Fixture {
        _dir,
        repo,
        idx,
        device,
    }
}

#[test]
fn is_skipped_metadata_entry_handles_case_folding_and_aliases() {
    let sensitive = NameFolding {
        case: false,
        normalization: Normalization::None,
    };
    let insensitive = NameFolding {
        case: true,
        normalization: Normalization::None,
    };

    // Exact lowercase .ord and .git are always skipped.
    for folding in [sensitive, insensitive] {
        for rel in [b"".as_slice(), b"sub".as_slice()] {
            assert!(is_skipped_metadata_entry(rel, b".ord", folding));
            assert!(is_skipped_metadata_entry(rel, b".git", folding));
        }
        // Root .ord-init-* staging directories are skipped only at root.
        assert!(is_skipped_metadata_entry(b"", b".ord-init-123", folding));
        assert!(!is_skipped_metadata_entry(
            b"sub",
            b".ord-init-123",
            folding
        ));
    }

    // ASCII case variants are skipped only at root when folding.case is true.
    for name in [
        b".ORD".as_slice(),
        b".Ord".as_slice(),
        b".GIT".as_slice(),
        b".Git".as_slice(),
    ] {
        assert!(is_skipped_metadata_entry(b"", name, insensitive));
        assert!(!is_skipped_metadata_entry(b"", name, sensitive));
        assert!(!is_skipped_metadata_entry(b"sub", name, insensitive));
        assert!(!is_skipped_metadata_entry(b"sub", name, sensitive));
    }

    // Non-case-folding repository aliases must never be skipped, even at root
    // on case-insensitive volumes.
    let non_folding_aliases: &[&[u8]] = &[
        b"GIT~1",
        b"ORD~1",
        b".git.",
        b".ord ",
        b".git:$DATA",
        b".ord.:stream",
        ".g\u{0131}t".as_bytes(),
        ".g\u{200C}it".as_bytes(),
        ".o\u{FEFF}rd".as_bytes(),
    ];
    for &alias in non_folding_aliases {
        assert!(
            !is_skipped_metadata_entry(b"", alias, insensitive),
            "non-case-folding alias {:?} must not be skipped",
            String::from_utf8_lossy(alias)
        );
    }
}

/// `GitWcRules` for `verify_wc_matches_state` tests that exercise the directory
/// walk on all platforms. `GitWcRules::default()` sets `symlinks_as_files` to
/// `cfg!(windows)`, which causes `verify_wc_matches_state` to conservatively
/// return `Ok(false)` before walking the working copy on Windows.
fn verify_rules() -> GitWcRules {
    GitWcRules {
        symlinks_as_files: false,
        ..GitWcRules::default()
    }
}

fn fresh_saved_state(f: &Fixture) -> WcState {
    let mut saved_state = WcState::load(&f.repo).unwrap();
    // Advance written_ms past the racily-clean / fingerprint settle window so
    // verify_wc_matches_state checks directory entries rather than mtime races.
    saved_state.written_ms = saved_state.written_ms.saturating_add(5_000);
    assert!(
        verify_wc_matches_state(&f.repo, &saved_state, &verify_rules()).unwrap(),
        "precondition: clean working copy must verify before introducing test entries"
    );
    saved_state
}

#[test]
fn case_folded_root_metadata_dirs_are_skipped_when_case_insensitive() {
    let mut f = setup();
    write(&f, "tracked.txt", b"hello");
    let _ = snap(&mut f);
    let saved_state = fresh_saved_state(&f);
    let f = set_case_insensitive(f, true);

    let git_dir = root(&f).join(".GIT");
    fs::create_dir(&git_dir).unwrap();
    fs::write(git_dir.join("HEAD"), b"ref: refs/heads/main\n").unwrap();

    let ord_dir = root(&f).join(".ORD");
    let created_upper_ord = if !ord_dir.exists() {
        fs::create_dir(&ord_dir).unwrap();
        fs::write(ord_dir.join("dummy"), b"metadata").unwrap();
        true
    } else {
        false
    };

    let serial = run_scan(&f, 1);
    let parallel = run_scan(&f, 4);

    assert_eq!(serial.changed, None);
    assert_eq!(serial.changed, parallel.changed);
    assert!(
        serial.report.warnings.is_empty(),
        "unexpected serial warnings: {:?}",
        serial.report.warnings
    );
    assert_eq!(serial.report.warnings, parallel.report.warnings);
    assert_eq!(serial.state.records, parallel.state.records);

    let entries = &serial.snapshot_tree.as_ref().unwrap().entries;
    assert!(entries.get(b".GIT/HEAD".as_slice()).is_none());
    if created_upper_ord {
        assert!(entries.get(b".ORD/dummy".as_slice()).is_none());
    }

    assert!(
        verify_wc_matches_state(&f.repo, &saved_state, &verify_rules()).unwrap(),
        "verify_wc_matches_state must return Ok(true) for case-folded root metadata dirs on case-insensitive volumes"
    );
}

#[test]
fn case_folded_root_metadata_dirs_warn_and_fail_verify_when_case_sensitive() {
    let mut f = setup();
    write(&f, "tracked.txt", b"hello");
    let _ = snap(&mut f);
    let saved_state = fresh_saved_state(&f);
    let f = set_case_insensitive(f, false);

    let mut expected_bad_names: Vec<&[u8]> = vec![b".GIT"];
    fs::create_dir(root(&f).join(".GIT")).unwrap();
    let ord_dir = root(&f).join(".ORD");
    if !ord_dir.exists() {
        fs::create_dir(&ord_dir).unwrap();
        expected_bad_names.push(b".ORD");
    }

    let serial = run_scan(&f, 1);
    let parallel = run_scan(&f, 4);

    assert_eq!(serial.changed, None);
    assert_eq!(serial.changed, parallel.changed);
    assert_eq!(serial.report.warnings, parallel.report.warnings);
    assert_eq!(serial.state.records, parallel.state.records);

    for name in expected_bad_names {
        let expected_warning = Warning::BadName {
            path: name.to_vec(),
        };
        assert!(
            serial.report.warnings.contains(&expected_warning),
            "expected BadName warning for {:?}: {:?}",
            String::from_utf8_lossy(name),
            serial.report.warnings
        );
    }

    assert!(
        !verify_wc_matches_state(&f.repo, &saved_state, &verify_rules()).unwrap(),
        "verify_wc_matches_state must return Ok(false) for case-folded root metadata dirs on case-sensitive volumes"
    );
}

#[test]
fn non_ascii_and_hfs_root_aliases_still_warn_and_fail_verify_when_case_insensitive() {
    #[cfg(unix)]
    let aliases: &[&str] = &[
        ".g\u{200C}it",
        ".g\u{0131}t",
        "GIT~9",
        ".git.",
        ".git:$DATA",
    ];
    #[cfg(not(unix))]
    let aliases: &[&str] = &[".g\u{200C}it", ".g\u{0131}t", "GIT~9"];

    let mut f = setup();
    write(&f, "tracked.txt", b"hello");
    let _ = snap(&mut f);
    let saved_state = fresh_saved_state(&f);
    let f = set_case_insensitive(f, true);

    for alias in aliases {
        fs::write(root(&f).join(alias), b"alias").unwrap();
    }

    let serial = run_scan(&f, 1);
    let parallel = run_scan(&f, 4);

    assert_eq!(serial.changed, None);
    assert_eq!(serial.changed, parallel.changed);
    assert_eq!(serial.report.warnings, parallel.report.warnings);
    assert_eq!(serial.state.records, parallel.state.records);

    for alias in aliases {
        let expected_warning = Warning::BadName {
            path: alias.as_bytes().to_vec(),
        };
        assert!(
            serial.report.warnings.contains(&expected_warning),
            "expected BadName warning for {alias:?}: {:?}",
            serial.report.warnings
        );
    }

    assert!(
        !verify_wc_matches_state(&f.repo, &saved_state, &verify_rules()).unwrap(),
        "verify_wc_matches_state must return Ok(false) for non-case-folding root aliases even when case_insensitive = true"
    );
}
