#![allow(unused_imports)]
#[cfg(all(unix, not(target_os = "macos")))]
use super::helpers::write_byte_path_scenario;
use super::helpers::{
    assert_checkout_differential, canonical_wc_state, case_transition_scenario, content_in,
    crash_before_changes, current_flat, dir_entries, fixed_wc_records, measure_drop,
    measure_one_leaf, measure_replacement, measure_subtree_leaves, measure_subtree_root,
    pending_obstructed_scenario, print_scaling_measurement, resume_left_scenario,
    run_checkout_once, scaling_records, serialized_records, set_listable, tree_of, with,
    with_folding, with_reasons, LegacyDropGuard, APFS, NTFS,
};
use crate::test_support::{
    assert_no_temp_files, blob, current_tree, file, go, read, record_restore, root, setup,
    snap_changed as snap, write,
};
use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::ops::test_support::Fixture;
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::wc::portable::{NameFolding, Normalization, Problem};
use pqvcs_cli_core::wc::state::{
    self, Entry, PathState, WcFingerprint, WcRecord, WcRecords, WcState,
};
use pqvcs_cli_core::wc::tree::{build_tree, EmptyDirs, TreeCache};
use pqvcs_cli_wc::wc::checkout::dir_cache::probe::checkout_probe;
use pqvcs_cli_wc::wc::checkout::dir_cache::{self, DirCache};
use pqvcs_cli_wc::wc::checkout::fault::{self, Point};
use pqvcs_cli_wc::wc::checkout::plan::{name_problem_for_platform, plan_and_diff_trees, Plan};
use pqvcs_cli_wc::wc::checkout::sync::PendingSync;
use pqvcs_cli_wc::wc::checkout::sync::{self, SyncPool, SYNC_WORKERS};
use pqvcs_cli_wc::wc::checkout::{
    abs_path, checkout, checkout_with_state, clash_losers, conflict_render_probe, drop_probe,
    drop_records, drop_records_keeping, format_marker, is_real_dir, legacy_drop,
    listing_has_folded_name, load_flat, marker_path, os_bytes, parse_marker, put_path, reason,
    rescue_parent, resume_report, retry_pending_report, same_entry, temp_path, Action,
    CheckoutReport, Ctx, Listing, Marker, MarkerDirty, PreparedWrite, Staged,
};
use pqvcs_kernel::chunk::{read_file, store_file, ChunkerParams};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, EntryKind, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::Duration;
#[test]
fn drop_records_scan_only_descendants_and_exact_ancestors() {
    let f = setup();
    let record = WcRecord {
        state: PathState::Normal(file(&f, b"scaling")),
        size: 7,
        mtime_ns: 8,
        fingerprint: None,
    };

    let mut one = scaling_records(&record, 10_000);
    let ((scanned, probes), _) = measure_drop(&mut one, b"large/leaf000000");
    assert_eq!((scanned, probes), (0, 2));

    let mut root = scaling_records(&record, 10_000);
    let ((scanned, probes), _) = measure_drop(&mut root, b"large");
    assert_eq!((scanned, probes), (1_000, 1_001));
}

#[test]
#[ignore]
fn drop_record_scaling_measurement() {
    let f = setup();
    let record = WcRecord {
        state: PathState::Normal(file(&f, b"scaling")),
        size: 7,
        mtime_ns: 8,
        fingerprint: None,
    };
    for n in [1_000, 10_000, 100_000] {
        for legacy in [true, false] {
            let _guard = LegacyDropGuard::new(legacy);
            let mode = if legacy { "before" } else { "after" };
            let (counts, elapsed) = measure_one_leaf(&record, n);
            print_scaling_measurement(n, mode, "one-leaf", counts, elapsed);
            let (counts, elapsed) = measure_subtree_leaves(&record, n);
            print_scaling_measurement(n, mode, "subtree-leaves(10%)", counts, elapsed);
            let (counts, elapsed) = measure_subtree_root(&record, n);
            print_scaling_measurement(n, mode, "subtree-root(10%)", counts, elapsed);
        }
    }
}

#[test]
fn drop_records_match_legacy_on_prefix_neighbors_and_arbitrary_bytes() {
    let f = setup();
    let base = fixed_wc_records(&f);
    let targets: Vec<&[u8]> = vec![b"a", b"a/b", b"ab", b"x/y", b"missing", b"a/\xffhigh"];
    for path in targets {
        let mut actual = base.clone();
        drop_records(&mut actual, path);
        let mut reference = base.clone();
        legacy_drop::drop_records(&mut reference, path);
        assert_eq!(actual, reference, "drop {path:?}");
        assert_eq!(
            serialized_records(&actual),
            serialized_records(&reference),
            "serialized drop {path:?}"
        );

        let keeps: [fn(&WcRecord) -> bool; 2] = [
            |r| matches!(r.state, PathState::Pending { wanted: None, .. }),
            |r| matches!(r.state, PathState::Unmaterialized { .. }),
        ];
        for keep in keeps {
            let mut actual = base.clone();
            drop_records_keeping(&mut actual, path, keep);
            let mut reference = base.clone();
            legacy_drop::drop_records_keeping(&mut reference, path, keep);
            assert_eq!(actual, reference, "keeping drop {path:?}");
            assert_eq!(
                serialized_records(&actual),
                serialized_records(&reference),
                "serialized keeping drop {path:?}"
            );
        }
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
#[test]
fn checkout_reports_and_state_match_legacy_for_prefixes_and_byte_names() {
    assert_checkout_differential(None, write_byte_path_scenario);
}

#[test]
fn checkout_reports_and_state_match_legacy_for_pending_and_obstructed_paths() {
    assert_checkout_differential(None, pending_obstructed_scenario);
}

#[test]
fn checkout_reports_and_state_match_legacy_for_resume_left_paths() {
    assert_checkout_differential(None, resume_left_scenario);
}

#[test]
fn checkout_reports_and_state_match_legacy_for_case_transitions() {
    assert_checkout_differential(Some(NTFS), case_transition_scenario);
}

#[test]
fn hfs_repository_aliases_are_not_materialized() {
    let mut f = setup();
    let mut entries = BTreeMap::new();
    let aliases = [
        ".g\u{200c}it",
        ".o\u{feff}rd",
        "d/\u{200e}.GIT",
        ".g\u{206f}i\u{202a}t",
    ];
    for alias in aliases {
        let path = format!("{alias}/file");
        entries.insert(path.into_bytes(), file(&f, b"aliased"));
        assert!(abs_path(&root(&f), alias.as_bytes()).is_none());
    }
    let ordinary = ".g\u{200c}itignore";
    entries.insert(ordinary.as_bytes().to_vec(), file(&f, b"ordinary"));
    let to = tree_of(&f, &entries);
    let report = go(&mut f, &to);
    assert_eq!(
        with_reasons(&f, &report.unmaterialized),
        aliases
            .into_iter()
            .map(|alias| (
                alias.as_bytes().to_vec(),
                pqvcs_cli_wc::wc::checkout::REPOSITORY_ALIAS.to_vec()
            ))
            .collect::<BTreeMap<_, _>>()
            .into_iter()
            .collect::<Vec<_>>()
    );
    assert_eq!(report.written, [ordinary.as_bytes()]);
    assert_eq!(read(&f, ordinary).as_deref(), Some(b"ordinary".as_slice()));
}

#[test]
fn hfs_control_byte_and_folded_aliases_are_not_materialized() {
    let mut f = setup();
    let git_dir = root(&f).join(".git");
    fs::create_dir_all(&git_dir).unwrap();
    fs::write(git_dir.join("HEAD"), b"ref: refs/heads/main\n").unwrap();
    let ord_config_before = fs::read(root(&f).join(".ord/config")).unwrap();

    let mut entries = BTreeMap::new();
    let aliases = [
        ".\x01git",
        ".\x08ord",
        ".\x0egit",
        ".\x1ford",
        ".\x7fgit",
        ".\x01g\u{0131}t",
    ];
    for alias in aliases {
        let path = format!("{alias}/HEAD");
        entries.insert(path.into_bytes(), file(&f, b"overwritten"));
        assert!(abs_path(&root(&f), alias.as_bytes()).is_none());
    }
    entries.insert(b"ok.txt".to_vec(), file(&f, b"ordinary"));

    let to = tree_of(&f, &entries);
    let report = go(&mut f, &to);
    assert_eq!(
        with_reasons(&f, &report.unmaterialized),
        aliases
            .into_iter()
            .map(|alias| (
                alias.as_bytes().to_vec(),
                pqvcs_cli_wc::wc::checkout::REPOSITORY_ALIAS.to_vec()
            ))
            .collect::<BTreeMap<_, _>>()
            .into_iter()
            .collect::<Vec<_>>()
    );
    assert_eq!(report.written, [b"ok.txt".as_slice()]);
    assert_eq!(read(&f, "ok.txt").as_deref(), Some(b"ordinary".as_slice()));
    assert_eq!(
        fs::read(git_dir.join("HEAD")).unwrap(),
        b"ref: refs/heads/main\n"
    );
    assert_eq!(
        fs::read(root(&f).join(".ord/config")).unwrap(),
        ord_config_before
    );
}

#[test]
fn a_change_after_the_prepass_gets_its_own_rescue() {
    let mut f = setup();
    write(&f, "a.txt", b"one");
    write(&f, "b.txt", b"other");
    assert!(snap(&mut f));
    let to = with(current_flat(&f), "a.txt", Some(file(&f, b"two")));
    let to = tree_of(&f, &with(to, "b.txt", None));
    let target = root(&f).join("a.txt");
    fault::set(move |p| {
        if *p == Point::BeforeReplace(b"a.txt".to_vec()) {
            fs::write(&target, b"a late edit, longer").unwrap();
        }
        false
    });
    let r = go(&mut f, &to);
    fault::clear();
    assert_eq!(r.rescues.len(), 1, "{r:?}");
    assert_eq!(
        content_in(&f, &r.rescues[0].revision, "a.txt").unwrap(),
        b"a late edit, longer"
    );
    assert_eq!(read(&f, "a.txt").unwrap(), b"two");
}

#[test]
fn a_rewrite_keeping_size_and_time_after_the_prepass_is_rescued() {
    let mut f = setup();
    write(&f, "a.txt", b"one");
    assert!(snap(&mut f));
    let to = tree_of(&f, &with(current_flat(&f), "a.txt", Some(file(&f, b"two"))));
    let target = root(&f).join("a.txt");
    fault::set(move |p| {
        if *p == Point::BeforeReplace(b"a.txt".to_vec()) {
            let time = fs::metadata(&target).unwrap().modified().unwrap();
            fs::write(&target, b"six").unwrap();
            File::options()
                .write(true)
                .open(&target)
                .unwrap()
                .set_modified(time)
                .unwrap();
        }
        false
    });
    let r = go(&mut f, &to);
    fault::clear();
    assert_eq!(r.rescues.len(), 1, "{r:?}");
    assert_eq!(
        content_in(&f, &r.rescues[0].revision, "a.txt").unwrap(),
        b"six"
    );
    assert_eq!(read(&f, "a.txt").unwrap(), b"two");
}

#[test]
fn clash_losers_follow_the_volume_folding() {
    let nfc = "caf\u{e9}".as_bytes();
    let nfd = "cafe\u{301}".as_bytes();
    let nfc_upper = "CAF\u{c9}".as_bytes();
    let nfd_mixed = "Cafe\u{301}".as_bytes();
    // NTFS keeps canonically equivalent spellings apart.
    assert!(clash_losers(&[nfc, nfd], NTFS).is_empty());
    // `cafe\u{301}` (`e` = 0x65) sorts before `caf\u{e9}` (0xc3), so NFC loses.
    assert_eq!(clash_losers(&[nfc, nfd], APFS), BTreeSet::from([0]));
    // `CAF\u{c9}` (`A` = 0x41) sorts before `Caf...` (`a` = 0x61) and `caf...`.
    assert_eq!(
        clash_losers(&[nfc, nfc_upper, nfd_mixed, b"other"], APFS),
        BTreeSet::from([0, 2])
    );
    assert_eq!(
        clash_losers(&[nfc, nfc_upper, nfd_mixed, b"other"], NTFS),
        BTreeSet::from([0])
    );

    // `j\u{30c}` composes to `\u{1f0}`, whose uppercase expands; the
    // decomposed case pair still clashes, and `J` (0x4a) wins.
    let j_upper = "J\u{30c}".as_bytes();
    let j_lower = "j\u{30c}".as_bytes();
    let j_composed = "\u{1f0}".as_bytes();
    for folding in [NTFS, APFS] {
        assert_eq!(
            clash_losers(&[j_lower, j_upper], folding),
            BTreeSet::from([0]),
            "{folding:?}"
        );
    }
    assert_eq!(
        clash_losers(&[j_lower, j_upper, j_composed], NTFS),
        BTreeSet::from([0])
    );
    assert_eq!(
        clash_losers(&[j_lower, j_upper, j_composed], APFS),
        BTreeSet::from([0, 2])
    );
}

#[test]
fn same_entry_tells_one_entry_from_two() {
    let f = setup();
    write(&f, "a", b"same");
    write(&f, "b", b"same");
    let (a, b) = (root(&f).join("a"), root(&f).join("b"));
    assert!(same_entry(&a, &a).unwrap());
    assert!(!same_entry(&a, &root(&f).join("missing")).unwrap());
    #[cfg(unix)]
    assert!(!same_entry(&a, &b).unwrap());
    let _ = b;
}

#[test]
fn resume_reuses_the_rescue_recorded_before_a_crash() {
    let mut f = setup();
    write(&f, "a.txt", b"tracked");
    assert!(snap(&mut f));
    write(&f, "a.txt", b"local bytes");
    let to = tree_of(
        &f,
        &with(current_flat(&f), "a.txt", Some(file(&f, b"checkout"))),
    );
    let from = record_restore(&mut f, &to);
    fault::set(|p| *p == Point::RescueRecorded);
    assert!(checkout(&f.repo, &mut f.idx, &f.device, &from, &to).is_err());
    fault::clear();
    let rescue_ops_before = f
        .idx
        .ops()
        .iter()
        .filter(|op| op.op_type == op_type::RESCUE)
        .count();
    assert_eq!(rescue_ops_before, 1);
    let recorded = f
        .idx
        .ops()
        .iter()
        .find(|op| op.op_type == op_type::RESCUE)
        .and_then(|op| op.created.first())
        .cloned()
        .unwrap();

    let report = resume_report(&f.repo, &mut f.idx, &f.device)
        .unwrap()
        .unwrap();

    let rescue_ops_after = f
        .idx
        .ops()
        .iter()
        .filter(|op| op.op_type == op_type::RESCUE)
        .count();
    assert_eq!(
        rescue_ops_after, rescue_ops_before,
        "recovery must not append a duplicate rescue operation"
    );
    assert_eq!(content_in(&f, &recorded, "a.txt").unwrap(), b"local bytes");
    // Resume is conservative for content that is neither side: it leaves
    // the file for the following snapshot instead of rewriting or
    // duplicating the rescue. The bytes remain reachable in the recorded
    // rescue above.
    assert!(report.rescues.is_empty(), "{report:?}");
    assert!(report.left.contains(&b"a.txt".to_vec()), "{report:?}");
    assert_eq!(read(&f, "a.txt").unwrap(), b"local bytes");
    assert!(!marker_path(&f.repo).exists());
}
