use super::{
    Canonical, DecodeError, Entry, EntryKind, FlatEntries, HashAlgorithm, ObjectId, PathState,
    WcFingerprint, WcRecord, WcState, WcStateDelta, FILE_NAME,
};
use crate::ops::test_support::TestDir;

fn id(n: u8) -> ObjectId {
    ObjectId::of_encoded(HashAlgorithm::Sha384, &[n])
}

fn entry(kind: EntryKind, n: u8) -> Entry {
    Entry {
        kind,
        target: id(n),
    }
}

fn normal_rec(n: u8, fingerprint: Option<WcFingerprint>) -> WcRecord {
    WcRecord {
        state: PathState::Normal(entry(EntryKind::File, n)),
        size: 16,
        mtime_ns: 1_000_000_000,
        fingerprint,
    }
}

#[test]
fn base_tree_and_summary_flags_round_trip_with_and_without_fingerprints() {
    let tree = id(42);
    let flags = WcState::FLAG_HAS_SUBMODULES | WcState::FLAG_HAS_CONFLICTS;

    // 1. Empty records + base_tree.
    let mut empty = WcState::new(100);
    empty.set_base_tree(Some(tree.clone()), WcState::FLAG_HAS_EMPTY_DIRS);
    let empty_bytes = empty.encode().unwrap();
    assert_eq!(WcState::decode(&empty_bytes).unwrap(), empty);

    // 2. Non-empty records without fingerprints + base_tree.
    let mut no_fp = WcState::new(200);
    no_fp.records.insert(b"a.txt".to_vec(), normal_rec(1, None));
    no_fp.set_base_tree(Some(tree.clone()), flags);
    let no_fp_bytes = no_fp.encode().unwrap();
    assert_eq!(WcState::decode(&no_fp_bytes).unwrap(), no_fp);

    // Legacy encoding (base_tree = None) has no trailing section.
    let mut legacy = no_fp.clone();
    legacy.set_base_tree(None, 0);
    let legacy_bytes = legacy.encode().unwrap();
    assert!(legacy_bytes.len() < no_fp_bytes.len());
    assert_eq!(WcState::decode(&legacy_bytes).unwrap(), legacy);

    // Every strict prefix of no_fp_bytes except the exact legacy boundary fails.
    for n in 0..no_fp_bytes.len() {
        if n == legacy_bytes.len() {
            assert_eq!(WcState::decode(&no_fp_bytes[..n]).unwrap(), legacy);
        } else {
            assert!(WcState::decode(&no_fp_bytes[..n]).is_err(), "prefix {n}");
        }
    }

    // 3. Non-empty records with fingerprints + base_tree.
    let mut with_fp = WcState::new(300);
    with_fp.records.insert(
        b"b.txt".to_vec(),
        normal_rec(
            2,
            Some(WcFingerprint::Unix {
                dev: 7,
                ino: 9,
                ctime_ns: 2_000_000_000,
                mode: 0o100644,
            }),
        ),
    );
    with_fp.set_base_tree(Some(tree), flags);
    let with_fp_bytes = with_fp.encode().unwrap();
    assert_eq!(WcState::decode(&with_fp_bytes).unwrap(), with_fp);

    // Unknown summary_flags bits are rejected on decode.
    let mut bad_flags = with_fp_bytes.clone();
    let len = bad_flags.len();
    bad_flags[len.saturating_sub(8)..].copy_from_slice(&(1u64 << 10).to_be_bytes());
    assert!(matches!(
        WcState::decode(&bad_flags),
        Err(DecodeError::InvalidValue {
            field: "wc-state summary_flags"
        })
    ));
}

#[test]
fn journal_preserves_and_updates_base_tree_across_frames() {
    let dir = TestDir::new();
    let base_path = dir.0.join(FILE_NAME);
    let tree1 = id(10);
    let tree2 = id(20);

    // Populate enough records so the journal stays below the 10% compaction threshold.
    let mut base = WcState::new(1_000);
    for i in 0..80usize {
        base.records.insert(
            format!("dir/file_{i:04}.txt").into_bytes(),
            normal_rec((i % 250) as u8, None),
        );
    }
    base.set_base_tree(Some(tree1.clone()), WcState::FLAG_HAS_SUBMODULES);
    base.save_to(&dir.0).unwrap();

    // TimestampOnly frame preserves base_tree and summary_flags.
    let mut loaded = WcState::load_from(&base_path).unwrap();
    assert_eq!(loaded.base_tree, Some(tree1.clone()));
    assert_eq!(loaded.summary_flags, WcState::FLAG_HAS_SUBMODULES);
    let ts_delta = WcStateDelta::TimestampOnly { written_ms: 5_000 };
    loaded.written_ms = 5_000;
    loaded.save_with_delta_to(&dir.0, Some(&ts_delta)).unwrap();
    let after_ts = WcState::load_from(&base_path).unwrap();
    assert_eq!(after_ts.written_ms, 5_000);
    assert_eq!(after_ts.base_tree, Some(tree1));
    assert_eq!(after_ts.summary_flags, WcState::FLAG_HAS_SUBMODULES);

    // Records frame with new base_tree updates base_tree and summary_flags.
    let mut loaded2 = after_ts;
    let new_rec = normal_rec(99, None);
    let rec_delta = WcStateDelta::Records {
        written_ms: 9_000,
        upserts: vec![(b"dir/file_0000.txt".to_vec(), new_rec.clone())],
        deletes: Vec::new(),
        base_tree: Some(tree2.clone()),
        summary_flags: WcState::FLAG_HAS_CONFLICTS,
        base_tree_stats: None,
    };
    loaded2.written_ms = 9_000;
    loaded2
        .records
        .insert(b"dir/file_0000.txt".to_vec(), new_rec);
    loaded2.set_base_tree(Some(tree2.clone()), WcState::FLAG_HAS_CONFLICTS);
    loaded2
        .save_with_delta_to(&dir.0, Some(&rec_delta))
        .unwrap();
    let after_rec = WcState::load_from(&base_path).unwrap();
    assert_eq!(after_rec, loaded2);
    assert_eq!(after_rec.base_tree, Some(tree2));
    assert_eq!(after_rec.summary_flags, WcState::FLAG_HAS_CONFLICTS);
}

#[test]
fn flat_entries_from_wc_records_omits_pending_removals() {
    let mut state = WcState::new(10);
    state.records.insert(b"a.txt".to_vec(), normal_rec(1, None));
    state.records.insert(
        b"b_pending_rm.txt".to_vec(),
        WcRecord {
            state: PathState::Pending {
                wanted: None,
                disk: id(2),
                reason: super::reason::IN_USE.to_vec(),
            },
            size: 10,
            mtime_ns: 0,
            fingerprint: None,
        },
    );
    state.records.insert(
        b"c_conflict.txt".to_vec(),
        WcRecord {
            state: PathState::ConflictWritten {
                conflict: id(3),
                written: None,
            },
            size: 0,
            mtime_ns: 0,
            fingerprint: None,
        },
    );
    let flat = FlatEntries::from_wc_records(&state.records);
    assert_eq!(flat.len(), 2);
    assert_eq!(
        flat.get(b"a.txt".as_slice()),
        Some(&entry(EntryKind::File, 1))
    );
    assert!(!flat.contains_key(b"b_pending_rm.txt".as_slice()));
    assert_eq!(
        flat.get(b"c_conflict.txt".as_slice()),
        Some(&entry(EntryKind::Conflict, 3))
    );
}

#[test]
fn base_tree_stats_round_trip_and_journal_replay_and_legacy_decode() {
    let dir = TestDir::new();
    let base_path = dir.0.join(FILE_NAME);
    let tree1 = id(11);
    let tree2 = id(22);
    let stats1 = crate::wc::tree::TreeStats::from_verified_parts(120, 2_400, 3).unwrap();
    let stats2 = crate::wc::tree::TreeStats::from_verified_parts(125, 2_550, 4).unwrap();

    let mut base = WcState::new(1_000);
    for i in 0..80usize {
        base.records.insert(
            format!("dir/file_{i:04}.txt").into_bytes(),
            normal_rec((i % 250) as u8, None),
        );
    }
    base.set_base_tree_with_stats(Some(tree1.clone()), 0, Some(stats1));
    let encoded = base.encode().unwrap();
    let decoded = WcState::decode(&encoded).unwrap();
    assert_eq!(decoded, base);
    assert_eq!(decoded.base_tree_stats, Some(stats1));

    // Legacy base_tree without stats decodes cleanly with base_tree_stats == None.
    let mut legacy = base.clone();
    legacy.set_base_tree(Some(tree1.clone()), 0);
    let legacy_decoded = WcState::decode(&legacy.encode().unwrap()).unwrap();
    assert_eq!(legacy_decoded.base_tree, Some(tree1.clone()));
    assert_eq!(legacy_decoded.base_tree_stats, None);

    // Journal TimestampOnly preserves base_tree_stats.
    base.save_to(&dir.0).unwrap();
    let mut loaded = WcState::load_from(&base_path).unwrap();
    assert_eq!(loaded.base_tree_stats, Some(stats1));
    let ts_delta = WcStateDelta::TimestampOnly { written_ms: 4_000 };
    loaded.written_ms = 4_000;
    loaded.save_with_delta_to(&dir.0, Some(&ts_delta)).unwrap();
    let after_ts = WcState::load_from(&base_path).unwrap();
    assert_eq!(after_ts.base_tree_stats, Some(stats1));

    // Journal Records frame updates base_tree_stats.
    let mut loaded2 = after_ts;
    let new_rec = normal_rec(77, None);
    let rec_delta = WcStateDelta::Records {
        written_ms: 8_000,
        upserts: vec![(b"dir/file_0000.txt".to_vec(), new_rec.clone())],
        deletes: Vec::new(),
        base_tree: Some(tree2.clone()),
        summary_flags: 0,
        base_tree_stats: Some(stats2),
    };
    loaded2.written_ms = 8_000;
    loaded2
        .records
        .insert(b"dir/file_0000.txt".to_vec(), new_rec);
    loaded2.set_base_tree_with_stats(Some(tree2.clone()), 0, Some(stats2));
    loaded2
        .save_with_delta_to(&dir.0, Some(&rec_delta))
        .unwrap();
    let after_rec = WcState::load_from(&base_path).unwrap();
    assert_eq!(after_rec, loaded2);
    assert_eq!(after_rec.base_tree, Some(tree2));
    assert_eq!(after_rec.base_tree_stats, Some(stats2));

    // Journal Records frame with upper-bound (non-exact max_depth) base_tree_stats.
    let tree3 = id(33);
    let stats3 =
        crate::wc::tree::TreeStats::from_verified_parts_with_exact(124, 2_530, 4, false).unwrap();
    let mut loaded3 = after_rec;
    let rec_delta_upper = WcStateDelta::Records {
        written_ms: 12_000,
        upserts: Vec::new(),
        deletes: vec![b"dir/file_0001.txt".to_vec()],
        base_tree: Some(tree3.clone()),
        summary_flags: 0,
        base_tree_stats: Some(stats3),
    };
    loaded3.written_ms = 12_000;
    loaded3.records.remove(b"dir/file_0001.txt".as_slice());
    loaded3.set_base_tree_with_stats(Some(tree3.clone()), 0, Some(stats3));
    loaded3
        .save_with_delta_to(&dir.0, Some(&rec_delta_upper))
        .unwrap();
    let after_upper = WcState::load_from(&base_path).unwrap();
    assert_eq!(after_upper, loaded3);
    assert_eq!(after_upper.base_tree, Some(tree3));
    assert_eq!(after_upper.base_tree_stats, Some(stats3));
    assert!(!after_upper.base_tree_stats.unwrap().max_depth_exact());
}

#[test]
fn upper_bound_base_tree_stats_round_trip_and_journal_replay() {
    let dir = TestDir::new();
    let base_path = dir.0.join(FILE_NAME);
    let journal_path = dir.0.join(super::JOURNAL_FILE_NAME);
    let tree1 = id(31);
    let tree2 = id(32);
    let tree3 = id(33);
    let exact_stats = crate::wc::tree::TreeStats::from_verified_parts(120, 2_400, 3).unwrap();
    let upper_stats =
        crate::wc::tree::TreeStats::from_verified_parts_with_exact(118, 2_350, 3, false).unwrap();
    assert!(!upper_stats.max_depth_exact());

    let mut base = WcState::new(1_000);
    for i in 0..80usize {
        base.records.insert(
            format!("dir/file_{i:04}.txt").into_bytes(),
            normal_rec((i % 250) as u8, None),
        );
    }

    // Direct encode/decode preserves max_depth_exact = false.
    base.set_base_tree_with_stats(Some(tree1.clone()), 0, Some(upper_stats));
    let decoded = WcState::decode(&base.encode().unwrap()).unwrap();
    assert_eq!(decoded, base);
    assert_eq!(decoded.base_tree_stats, Some(upper_stats));
    assert!(!decoded.base_tree_stats.unwrap().max_depth_exact());

    // Start from an exact-depth base snapshot, then append a journal Records frame
    // carrying upper-bound TreeStats (FRAME_KIND_RECORDS_WITH_BASE_STATS_UPPER).
    base.set_base_tree_with_stats(Some(tree1), 0, Some(exact_stats));
    base.save_to(&dir.0).unwrap();

    let mut loaded = WcState::load_from(&base_path).unwrap();
    let deleted = b"dir/file_0000.txt".to_vec();
    let upper_delta = WcStateDelta::Records {
        written_ms: 4_000,
        upserts: Vec::new(),
        deletes: vec![deleted.clone()],
        base_tree: Some(tree2.clone()),
        summary_flags: 0,
        base_tree_stats: Some(upper_stats),
    };
    loaded.written_ms = 4_000;
    loaded.records.remove(&deleted);
    loaded.set_base_tree_with_stats(Some(tree2.clone()), 0, Some(upper_stats));
    loaded
        .save_with_delta_to(&dir.0, Some(&upper_delta))
        .unwrap();
    assert!(
        journal_path.exists(),
        "delta must append to wc-state.journal rather than compacting"
    );

    let after_upper = WcState::load_from(&base_path).unwrap();
    assert_eq!(after_upper, loaded);
    assert_eq!(after_upper.base_tree, Some(tree2));
    assert_eq!(after_upper.base_tree_stats, Some(upper_stats));
    assert!(!after_upper.base_tree_stats.unwrap().max_depth_exact());

    // A subsequent journal frame can transition back to exact TreeStats.
    let mut loaded2 = after_upper;
    let restored = normal_rec(88, None);
    let exact_delta = WcStateDelta::Records {
        written_ms: 8_000,
        upserts: vec![(deleted.clone(), restored.clone())],
        deletes: Vec::new(),
        base_tree: Some(tree3.clone()),
        summary_flags: 0,
        base_tree_stats: Some(exact_stats),
    };
    loaded2.written_ms = 8_000;
    loaded2.records.insert(deleted, restored);
    loaded2.set_base_tree_with_stats(Some(tree3.clone()), 0, Some(exact_stats));
    loaded2
        .save_with_delta_to(&dir.0, Some(&exact_delta))
        .unwrap();
    assert!(journal_path.exists());

    let after_exact = WcState::load_from(&base_path).unwrap();
    assert_eq!(after_exact, loaded2);
    assert_eq!(after_exact.base_tree, Some(tree3));
    assert_eq!(after_exact.base_tree_stats, Some(exact_stats));
    assert!(after_exact.base_tree_stats.unwrap().max_depth_exact());
}

#[test]
fn extended_summary_flags_round_trip_and_legacy_fallback() {
    use std::path::Path;

    let tree = id(55);

    // Clean records produce FLAG_EXTENDED_SUMMARY with max path length encoded.
    let mut clean = WcState::new(10);
    clean
        .records
        .insert(b"dir/clean.txt".to_vec(), normal_rec(1, None));
    let clean_flags = clean.summary_flags_from_records(false);
    clean.set_base_tree(Some(tree.clone()), clean_flags);
    assert!(clean.has_extended_summary());
    assert!(!clean.has_conflicts());
    assert!(!clean.has_submodules());
    assert!(!clean.has_unmaterialized());
    assert!(!clean.has_pending());
    assert!(!clean.may_have_portability_warnings(Path::new("/tmp/repo")));
    // Moving the repo under a root that pushes base_units + max_len > 260
    // conservatively triggers a portability scan.
    let deep_root = format!("/{}", "a".repeat(250));
    assert!(clean.may_have_portability_warnings(Path::new(&deep_root)));
    let encoded = clean.encode().unwrap();
    assert_eq!(WcState::decode(&encoded).unwrap(), clean);

    // Legacy summary_flags without FLAG_EXTENDED_SUMMARY conservatively fall back.
    let mut legacy = clean.clone();
    legacy.set_base_tree(Some(tree.clone()), 0);
    assert!(!legacy.has_extended_summary());
    assert!(legacy.has_unmaterialized());
    assert!(legacy.has_pending());
    assert!(legacy.may_have_portability_warnings(Path::new("/tmp/repo")));
    let legacy_encoded = legacy.encode().unwrap();
    let legacy_decoded = WcState::decode(&legacy_encoded).unwrap();
    assert!(!legacy_decoded.has_extended_summary());
    assert!(legacy_decoded.has_unmaterialized());
    assert!(legacy_decoded.has_pending());
    assert!(legacy_decoded.may_have_portability_warnings(Path::new("/tmp/repo")));

    // Unmaterialized, pending (including wanted: None), conflict, submodule, and
    // tree-intrinsic portability issues all set their respective flags.
    let mut flagged = WcState::new(20);
    flagged.records.insert(
        b"unmat.txt".to_vec(),
        WcRecord {
            state: PathState::Unmaterialized {
                entry: entry(EntryKind::File, 2),
                reason: b"not UTF-8".to_vec(),
            },
            size: 0,
            mtime_ns: 0,
            fingerprint: None,
        },
    );
    flagged.records.insert(
        b"pending_rm.txt".to_vec(),
        WcRecord {
            state: PathState::Pending {
                wanted: None,
                disk: id(3),
                reason: super::reason::IN_USE.to_vec(),
            },
            size: 5,
            mtime_ns: 0,
            fingerprint: None,
        },
    );
    flagged.records.insert(
        b"sub".to_vec(),
        WcRecord {
            state: PathState::Normal(entry(EntryKind::Submodule, 4)),
            size: 0,
            mtime_ns: 0,
            fingerprint: None,
        },
    );
    flagged.records.insert(
        b"conflict.txt".to_vec(),
        WcRecord {
            state: PathState::ConflictWritten {
                conflict: id(5),
                written: None,
            },
            size: 0,
            mtime_ns: 0,
            fingerprint: None,
        },
    );
    flagged
        .records
        .insert(b"CON.txt".to_vec(), normal_rec(6, None));
    let flags = flagged.summary_flags_from_records(false);
    flagged.set_base_tree(Some(tree.clone()), flags);
    assert!(flagged.has_extended_summary());
    assert!(flagged.has_unmaterialized());
    assert!(flagged.has_pending());
    assert!(flagged.has_submodules());
    assert!(flagged.has_conflicts());
    assert!(flagged.may_have_portability_warnings(Path::new("/a")));
    let flagged_encoded = flagged.encode().unwrap();
    assert_eq!(WcState::decode(&flagged_encoded).unwrap(), flagged);

    // Case-clash siblings set FLAG_HAS_PORTABILITY_ISSUES.
    let mut clash = WcState::new(30);
    clash
        .records
        .insert(b"Readme.md".to_vec(), normal_rec(7, None));
    clash
        .records
        .insert(b"readme.md".to_vec(), normal_rec(8, None));
    let clash_flags = clash.summary_flags_from_records(false);
    clash.set_base_tree(Some(tree.clone()), clash_flags);
    assert!(clash.may_have_portability_warnings(Path::new("/a")));

    // Saturated path length (>= 255 bytes) conservatively triggers portability scan.
    let mut long_path = WcState::new(40);
    let rel = format!("{}/{}/file.txt", "d".repeat(120), "e".repeat(130));
    long_path
        .records
        .insert(rel.into_bytes(), normal_rec(9, None));
    let long_flags = long_path.summary_flags_from_records(false);
    long_path.set_base_tree(Some(tree), long_flags);
    assert!(long_path.has_extended_summary());
    assert!(long_path.may_have_portability_warnings(Path::new("/a")));
}

#[test]
fn journal_replays_upper_bound_base_tree_stats_frame() {
    use crate::wc::tree::TreeStats;

    let dir = TestDir::new();
    let base_path = dir.0.join(FILE_NAME);
    let tree1 = id(11);
    let tree2 = id(22);

    // Populate enough records so the journal stays below the 10% compaction threshold.
    let mut base = WcState::new(1_000);
    for i in 0..80usize {
        base.records.insert(
            format!("dir/file_{i:04}.txt").into_bytes(),
            normal_rec((i % 250) as u8, None),
        );
    }
    base.set_base_tree(Some(tree1), 0);
    base.save_to(&dir.0).unwrap();

    let upper_stats = TreeStats::from_verified_parts_with_exact(80, 1200, 3, false).unwrap();
    let mut loaded = WcState::load_from(&base_path).unwrap();
    let delta = WcStateDelta::Records {
        written_ms: 2_000,
        upserts: vec![(b"dir/file_0000.txt".to_vec(), normal_rec(99, None))],
        deletes: Vec::new(),
        base_tree: Some(tree2.clone()),
        summary_flags: 0,
        base_tree_stats: Some(upper_stats),
    };
    loaded.written_ms = 2_000;
    loaded.set_base_tree_with_stats(Some(tree2.clone()), 0, Some(upper_stats));
    loaded.save_with_delta_to(&dir.0, Some(&delta)).unwrap();

    assert!(dir.0.join(super::journal::JOURNAL_FILE_NAME).exists());
    let replayed = WcState::load_from(&base_path).unwrap();
    assert_eq!(replayed.written_ms, 2_000);
    assert_eq!(replayed.base_tree, Some(tree2));
    assert_eq!(replayed.base_tree_stats, Some(upper_stats));
    assert!(!replayed.base_tree_stats.unwrap().max_depth_exact());
}
