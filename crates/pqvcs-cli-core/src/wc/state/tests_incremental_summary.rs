use std::path::Path;

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::EntryKind;

use super::{
    flat_entries_record_scan_count, reason, reset_flat_entries_record_scan_count,
    reset_summary_full_scan_count, summary_full_scan_count, Entry, PathState, WcRecord, WcState,
};

const MAX_PATH_LEN_MASK: u64 = 0xFF << 16;

fn id(byte: u8) -> ObjectId {
    ObjectId::of_encoded(pqvcs_kernel::hash::HashAlgorithm::Sha384, &[byte])
}

fn entry(kind: EntryKind, byte: u8) -> Entry {
    Entry {
        kind,
        target: id(byte),
    }
}

fn normal_rec(byte: u8) -> WcRecord {
    WcRecord {
        state: PathState::Normal(entry(EntryKind::File, byte)),
        size: 12,
        mtime_ns: 1_000,
        fingerprint: None,
    }
}

fn assert_flags_match_or_conservative_len(actual: u64, exact: u64, context: &str) {
    assert_eq!(
        actual & !MAX_PATH_LEN_MASK,
        exact & !MAX_PATH_LEN_MASK,
        "non-length summary flags mismatch ({context}): actual={actual:#x}, exact={exact:#x}"
    );
    if exact & WcState::FLAG_HAS_PORTABILITY_ISSUES != 0 {
        assert_eq!(
            actual & MAX_PATH_LEN_MASK,
            0,
            "max_path_len bits must be zero when FLAG_HAS_PORTABILITY_ISSUES is set ({context})"
        );
    } else {
        assert!(
            (actual & MAX_PATH_LEN_MASK) >= (exact & MAX_PATH_LEN_MASK),
            "max_path_len must be a conservative upper bound ({context}): actual={actual:#x}, exact={exact:#x}"
        );
    }
}

#[test]
fn incremental_edit_add_and_normal_delete_avoid_full_scan() {
    let tree1 = id(1);
    let tree2 = id(2);
    let mut state = WcState::new(100);
    for i in 0..50usize {
        state.records.insert(
            format!("dir/file_{i:02}.txt").into_bytes(),
            normal_rec(i as u8),
        );
    }
    let init_flags = state.summary_flags_from_records(false);
    state.set_base_tree(Some(tree1), init_flags);

    // 1. In-place edit of an existing normal file: zero full scans, exact flags reused.
    reset_summary_full_scan_count();
    let edit_flags = state.apply_delta_and_update_summary_flags(
        &[(b"dir/file_00.txt".to_vec(), normal_rec(99))],
        &[],
        false,
    );
    assert_eq!(summary_full_scan_count(), 0);
    assert_eq!(edit_flags, init_flags);
    assert_eq!(edit_flags, state.summary_flags_from_records(false));
    state.set_base_tree(Some(tree2.clone()), edit_flags);

    // 2. Adding a longer clean path raises max_path_len without a full scan.
    let long_rel = b"dir/nested/much_longer_clean_filename.txt".to_vec();
    reset_summary_full_scan_count();
    let add_flags = state.apply_delta_and_update_summary_flags(
        &[(long_rel.clone(), normal_rec(77))],
        &[],
        false,
    );
    assert_eq!(summary_full_scan_count(), 0);
    assert_eq!(add_flags, state.summary_flags_from_records(false));
    assert_ne!(add_flags, edit_flags);
    state.set_base_tree(Some(tree2.clone()), add_flags);

    // 3. Deleting a normal file preserves conservative max_path_len without a full scan.
    reset_summary_full_scan_count();
    let del_flags = state.apply_delta_and_update_summary_flags(&[], &[long_rel], false);
    assert_eq!(summary_full_scan_count(), 0);
    assert_eq!(del_flags, add_flags);
    assert_flags_match_or_conservative_len(
        del_flags,
        state.summary_flags_from_records(false),
        "normal delete",
    );
    state.set_base_tree(Some(tree2), del_flags);
}

#[test]
fn incremental_addition_detects_windows_name_case_clash_and_saturated_length() {
    let tree = id(10);

    // Windows reserved name sets FLAG_HAS_PORTABILITY_ISSUES and clears max_path_len without full scan.
    let mut win = WcState::new(10);
    win.records.insert(b"src/main.rs".to_vec(), normal_rec(1));
    let base_flags = win.summary_flags_from_records(false);
    win.set_base_tree(Some(tree.clone()), base_flags);

    reset_summary_full_scan_count();
    let flags = win.apply_delta_and_update_summary_flags(
        &[(b"src/CON.txt".to_vec(), normal_rec(2))],
        &[],
        false,
    );
    assert_eq!(summary_full_scan_count(), 0);
    assert_eq!(flags, win.summary_flags_from_records(false));
    assert_ne!(flags & WcState::FLAG_HAS_PORTABILITY_ISSUES, 0);
    assert_eq!(flags & MAX_PATH_LEN_MASK, 0);

    // Case clash against an existing sibling sets FLAG_HAS_PORTABILITY_ISSUES without full scan.
    let mut clash = WcState::new(10);
    clash
        .records
        .insert(b"docs/Readme.md".to_vec(), normal_rec(1));
    clash.records.insert(b"src/lib.rs".to_vec(), normal_rec(2));
    let clash_base = clash.summary_flags_from_records(false);
    clash.set_base_tree(Some(tree.clone()), clash_base);

    reset_summary_full_scan_count();
    let clash_flags = clash.apply_delta_and_update_summary_flags(
        &[(b"docs/readme.md".to_vec(), normal_rec(3))],
        &[],
        false,
    );
    assert_eq!(summary_full_scan_count(), 0);
    assert_eq!(clash_flags, clash.summary_flags_from_records(false));
    assert_ne!(clash_flags & WcState::FLAG_HAS_PORTABILITY_ISSUES, 0);

    // Saturated path length (>= 255 bytes) sets max_path_len to 255 without full scan.
    let mut sat = WcState::new(10);
    sat.records.insert(b"a.txt".to_vec(), normal_rec(1));
    let sat_base = sat.summary_flags_from_records(false);
    sat.set_base_tree(Some(tree.clone()), sat_base);

    let deep = format!("{}/{}/file.txt", "d".repeat(130), "e".repeat(130)).into_bytes();
    reset_summary_full_scan_count();
    let sat_flags = sat.apply_delta_and_update_summary_flags(&[(deep, normal_rec(2))], &[], false);
    assert_eq!(summary_full_scan_count(), 0);
    assert_eq!(sat_flags, sat.summary_flags_from_records(false));
    sat.set_base_tree(Some(tree), sat_flags);
    assert!(sat.may_have_portability_warnings(Path::new("/a")));
}

#[test]
fn removing_special_or_portability_paths_and_legacy_state_fall_back_exactly() {
    let tree = id(20);

    // Legacy state without FLAG_EXTENDED_SUMMARY falls back once.
    let mut legacy = WcState::new(10);
    legacy.records.insert(b"a.txt".to_vec(), normal_rec(1));
    legacy.set_base_tree(Some(tree.clone()), 0);
    reset_summary_full_scan_count();
    let legacy_flags = legacy.apply_delta_and_update_summary_flags(
        &[(b"a.txt".to_vec(), normal_rec(2))],
        &[],
        false,
    );
    assert_eq!(summary_full_scan_count(), 1);
    assert_eq!(legacy_flags, legacy.summary_flags_from_records(false));

    // Removing conflict, submodule, unmaterialized, pending, and portability-issue paths
    // each fall back and match full recomputation exactly.
    let cases: [(&[u8], WcRecord); 5] = [
        (
            b"conflict.txt",
            WcRecord {
                state: PathState::ConflictWritten {
                    conflict: id(1),
                    written: None,
                },
                size: 0,
                mtime_ns: 0,
                fingerprint: None,
            },
        ),
        (
            b"sub",
            WcRecord {
                state: PathState::Normal(entry(EntryKind::Submodule, 2)),
                size: 0,
                mtime_ns: 0,
                fingerprint: None,
            },
        ),
        (
            b"unmat.txt",
            WcRecord {
                state: PathState::Unmaterialized {
                    entry: entry(EntryKind::File, 3),
                    reason: reason::KIND_MISMATCH.to_vec(),
                },
                size: 0,
                mtime_ns: 0,
                fingerprint: None,
            },
        ),
        (
            b"pending.txt",
            WcRecord {
                state: PathState::Pending {
                    wanted: None,
                    disk: id(4),
                    reason: reason::IN_USE.to_vec(),
                },
                size: 1,
                mtime_ns: 0,
                fingerprint: None,
            },
        ),
        (b"CON.txt", normal_rec(5)),
    ];

    for (path, special_rec) in cases {
        let mut st = WcState::new(10);
        st.records.insert(b"keep.txt".to_vec(), normal_rec(10));
        st.records.insert(path.to_vec(), special_rec);
        let init = st.summary_flags_from_records(false);
        st.set_base_tree(Some(tree.clone()), init);

        reset_summary_full_scan_count();
        let after = st.apply_delta_and_update_summary_flags(&[], &[path.to_vec()], false);
        assert_eq!(
            summary_full_scan_count(),
            1,
            "removing special path {} should trigger fallback",
            String::from_utf8_lossy(path)
        );
        assert_eq!(after, st.summary_flags_from_records(false));
    }
}

#[test]
fn can_derive_flat_entries_is_o1_on_clean_state_and_exact_on_fallback() {
    let tree = id(30);

    // 1. Clean synchronized state with extended summary: O(1), zero record scans.
    let mut clean = WcState::new(10);
    for i in 0..32usize {
        clean
            .records
            .insert(format!("d/f_{i:02}.txt").into_bytes(), normal_rec(i as u8));
    }
    let clean_flags = clean.summary_flags_from_records(false);
    clean.set_base_tree(Some(tree.clone()), clean_flags);

    reset_flat_entries_record_scan_count();
    assert!(clean.can_derive_flat_entries(&tree));
    assert_eq!(
        flat_entries_record_scan_count(),
        0,
        "can_derive_flat_entries must not scan records on clean extended-summary state"
    );

    // 2. Legacy state without FLAG_EXTENDED_SUMMARY falls back and returns true.
    let mut legacy = clean.clone();
    legacy.set_base_tree(Some(tree.clone()), 0);
    reset_flat_entries_record_scan_count();
    assert!(legacy.can_derive_flat_entries(&tree));
    assert_eq!(flat_entries_record_scan_count(), 1);

    // 3. Unmaterialized file record falls back and returns true (no directory record).
    let mut unmat_file = clean.clone();
    unmat_file.records.insert(
        b"u_file.txt".to_vec(),
        WcRecord {
            state: PathState::Unmaterialized {
                entry: entry(EntryKind::File, 7),
                reason: reason::KIND_MISMATCH.to_vec(),
            },
            size: 0,
            mtime_ns: 0,
            fingerprint: None,
        },
    );
    let uf_flags = unmat_file.summary_flags_from_records(false);
    unmat_file.set_base_tree(Some(tree.clone()), uf_flags);
    reset_flat_entries_record_scan_count();
    assert!(unmat_file.can_derive_flat_entries(&tree));
    assert_eq!(flat_entries_record_scan_count(), 1);

    // 4. Unmaterialized directory record falls back and returns false.
    let mut unmat_dir = clean.clone();
    unmat_dir.records.insert(
        b"u_dir".to_vec(),
        WcRecord {
            state: PathState::Unmaterialized {
                entry: entry(EntryKind::Directory, 8),
                reason: reason::KIND_MISMATCH.to_vec(),
            },
            size: 0,
            mtime_ns: 0,
            fingerprint: None,
        },
    );
    let ud_flags = unmat_dir.summary_flags_from_records(false);
    unmat_dir.set_base_tree(Some(tree.clone()), ud_flags);
    reset_flat_entries_record_scan_count();
    assert!(!unmat_dir.can_derive_flat_entries(&tree));
    assert_eq!(flat_entries_record_scan_count(), 1);
}

#[test]
fn direct_record_mutations_invalidate_cached_summary_flags_and_refresh_on_encode() {
    use pqvcs_kernel::encoding::Canonical;

    let tree = id(31);
    let mut state = WcState::new(100);
    let init_flags = state.summary_flags_from_records(false);
    state.set_base_tree(Some(tree.clone()), init_flags);
    assert!(state.has_extended_summary());
    assert!(!state.has_conflicts());
    assert!(!state.has_submodules());
    assert!(!state.has_unmaterialized());
    assert!(!state.has_pending());
    assert!(!state.may_have_portability_warnings(Path::new("/w")));

    // Out-of-band direct record mutations (as used by `ord sparse` or test
    // fixtures) must invalidate cached summary flags in memory.
    state.records.insert(
        b"NUL".to_vec(),
        WcRecord {
            state: PathState::Unmaterialized {
                entry: entry(EntryKind::File, 2),
                reason: b"reserved name".to_vec(),
            },
            size: 0,
            mtime_ns: 0,
            fingerprint: None,
        },
    );
    state.records.insert(
        b"conflict.txt".to_vec(),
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

    assert!(!state.has_extended_summary());
    assert!(state.has_conflicts());
    assert!(state.has_submodules());
    assert!(state.has_unmaterialized());
    assert!(state.has_pending());
    assert!(state.may_have_portability_warnings(Path::new("/w")));

    // Encoding/persisting a directly mutated state recomputes exact flags.
    let decoded = WcState::decode(&state.encode().unwrap()).unwrap();
    let expected = decoded.summary_flags_from_records(false);
    assert_eq!(decoded.summary_flags, expected);
    assert!(decoded.has_extended_summary());
    assert!(decoded.has_conflicts());
    assert!(decoded.has_unmaterialized());
    assert!(!decoded.has_pending());
    assert!(!decoded.has_submodules());
    assert!(decoded.may_have_portability_warnings(Path::new("/w")));

    // Calling apply_delta_and_update_summary_flags on a directly mutated
    // in-memory state falls back to full recomputation instead of trusting
    // stale flags.
    reset_summary_full_scan_count();
    let refreshed = state.apply_delta_and_update_summary_flags(
        &[(b"clean.txt".to_vec(), normal_rec(4))],
        &[],
        false,
    );
    assert_eq!(summary_full_scan_count(), 1);
    assert_eq!(refreshed, state.summary_flags_from_records(false));
    assert_ne!(refreshed & WcState::FLAG_HAS_CONFLICTS, 0);
    assert_ne!(refreshed & WcState::FLAG_HAS_UNMATERIALIZED, 0);
    assert_ne!(refreshed & WcState::FLAG_HAS_PORTABILITY_ISSUES, 0);
}

#[test]
fn randomized_delta_sequences_match_full_summary_recomputation() {
    let paths: &[&[u8]] = &[
        b"a.txt",
        b"A.txt",
        b"dir/alpha.txt",
        b"dir/ALPHA.txt",
        b"dir/sub/deep_file_name.rs",
        b"dir/CON.txt",
        b"submod",
        b"conflict.txt",
        b"unmat_dir",
        b"pending_rm.txt",
    ];

    let mut rng: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next_u64 = || {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };

    let tree = id(40);
    let mut state = WcState::new(1);
    let init_flags = state.summary_flags_from_records(false);
    state.set_base_tree(Some(tree.clone()), init_flags);

    for step in 0..250usize {
        let has_empty_dirs = (next_u64() & 1) != 0;
        let upsert_count = (next_u64() % 4) as usize;
        let delete_count = (next_u64() % 3) as usize;

        let mut upserts = Vec::with_capacity(upsert_count);
        for _ in 0..upsert_count {
            let p = paths[(next_u64() as usize) % paths.len()].to_vec();
            let variant = next_u64() % 7;
            let b = (next_u64() & 0xFF) as u8;
            let rec = match variant {
                0..=2 => normal_rec(b),
                3 => WcRecord {
                    state: PathState::Normal(entry(EntryKind::Submodule, b)),
                    size: 0,
                    mtime_ns: 0,
                    fingerprint: None,
                },
                4 => WcRecord {
                    state: PathState::ConflictWritten {
                        conflict: id(b),
                        written: None,
                    },
                    size: 0,
                    mtime_ns: 0,
                    fingerprint: None,
                },
                5 => WcRecord {
                    state: PathState::Unmaterialized {
                        entry: entry(
                            if (next_u64() & 1) == 0 {
                                EntryKind::File
                            } else {
                                EntryKind::Directory
                            },
                            b,
                        ),
                        reason: reason::KIND_MISMATCH.to_vec(),
                    },
                    size: 0,
                    mtime_ns: 0,
                    fingerprint: None,
                },
                _ => WcRecord {
                    state: PathState::Pending {
                        wanted: if (next_u64() & 1) == 0 {
                            None
                        } else {
                            Some(entry(EntryKind::File, b))
                        },
                        disk: id(b),
                        reason: reason::IN_USE.to_vec(),
                    },
                    size: 1,
                    mtime_ns: 0,
                    fingerprint: None,
                },
            };
            upserts.push((p, rec));
        }

        let mut deletes = Vec::with_capacity(delete_count);
        for _ in 0..delete_count {
            deletes.push(paths[(next_u64() as usize) % paths.len()].to_vec());
        }

        let flags = state.apply_delta_and_update_summary_flags(&upserts, &deletes, has_empty_dirs);
        state.set_base_tree(Some(tree.clone()), flags);

        let exact = state.summary_flags_from_records(has_empty_dirs);
        assert_flags_match_or_conservative_len(flags, exact, &format!("step {step}"));

        let expected_can_derive = !has_empty_dirs
            && !state.records.values().any(|rec| {
                rec.state
                    .entry_ref()
                    .is_some_and(|(kind, _)| kind == EntryKind::Directory)
            });
        assert_eq!(
            state.can_derive_flat_entries(&tree),
            expected_can_derive,
            "can_derive_flat_entries mismatch at step {step}"
        );
    }
}

#[test]
#[ignore = "benchmark: run with --release -- --ignored --nocapture"]
fn incremental_summary_scaling_benchmark() {
    use std::time::Instant;

    let tree = id(50);
    let n_dirs = 200usize;
    let files_per_dir = 100usize; // 20,000 tracked files
    let mut base = WcState::new(100);
    for d in 0..n_dirs {
        for f in 0..files_per_dir {
            base.records.insert(
                format!("pkg_{d:03}/src/module_{f:03}.rs").into_bytes(),
                normal_rec(((d + f) & 0xFF) as u8),
            );
        }
    }
    let flags = base.summary_flags_from_records(false);
    base.set_base_tree(Some(tree.clone()), flags);

    let iters = 100u32;

    // 1. Full recomputation baseline (before).
    let t0 = Instant::now();
    let mut sink = 0u64;
    for _ in 0..iters {
        sink ^= base.summary_flags_from_records(false);
    }
    let full_summary_us = t0.elapsed().as_secs_f64() * 1e6 / f64::from(iters);

    // 2. Incremental single-file edit (after).
    let mut edit_state = base.clone();
    let edit_upsert = vec![(b"pkg_050/src/module_050.rs".to_vec(), normal_rec(200))];
    let t1 = Instant::now();
    for _ in 0..iters {
        let f = edit_state.apply_delta_and_update_summary_flags(&edit_upsert, &[], false);
        edit_state.set_base_tree(Some(tree.clone()), f);
        sink ^= f;
    }
    let inc_edit_us = t1.elapsed().as_secs_f64() * 1e6 / f64::from(iters);

    // 3. Incremental single-file add + normal delete (after).
    let mut add_del_state = base.clone();
    let added_path = b"pkg_050/src/newly_added_file.rs".to_vec();
    let add_upsert = vec![(added_path.clone(), normal_rec(201))];
    let del_paths = vec![added_path];
    let t2 = Instant::now();
    let mut add_us_total = 0.0;
    let mut del_us_total = 0.0;
    for _ in 0..iters {
        let ta = Instant::now();
        let fa = add_del_state.apply_delta_and_update_summary_flags(&add_upsert, &[], false);
        add_del_state.set_base_tree(Some(tree.clone()), fa);
        add_us_total += ta.elapsed().as_secs_f64() * 1e6;
        sink ^= fa;

        let td = Instant::now();
        let fd = add_del_state.apply_delta_and_update_summary_flags(&[], &del_paths, false);
        add_del_state.set_base_tree(Some(tree.clone()), fd);
        del_us_total += td.elapsed().as_secs_f64() * 1e6;
        sink ^= fd;
    }
    let inc_add_us = add_us_total / f64::from(iters);
    let inc_del_us = del_us_total / f64::from(iters);
    let _ = t2;

    // 4. can_derive_flat_entries: legacy O(N) scan (before) vs O(1) extended summary (after).
    let mut legacy = base.clone();
    legacy.set_base_tree(Some(tree.clone()), 0);
    let flat_iters = 5_000u32;
    let t3 = Instant::now();
    for _ in 0..flat_iters {
        sink ^= u64::from(legacy.can_derive_flat_entries(&tree));
    }
    let flat_legacy_us = t3.elapsed().as_secs_f64() * 1e6 / f64::from(flat_iters);

    let t4 = Instant::now();
    for _ in 0..flat_iters {
        sink ^= u64::from(base.can_derive_flat_entries(&tree));
    }
    let flat_o1_us = t4.elapsed().as_secs_f64() * 1e6 / f64::from(flat_iters);

    eprintln!(
        "20k-file benchmark (sink={sink}):\n\
         - summary_flags_from_records (before): {full_summary_us:.2} us/op\n\
         - incremental edit (after):            {inc_edit_us:.2} us/op ({:.1}x faster)\n\
         - incremental add (after):             {inc_add_us:.2} us/op ({:.1}x faster)\n\
         - incremental normal delete (after):   {inc_del_us:.2} us/op ({:.1}x faster)\n\
         - can_derive_flat_entries O(N) before: {flat_legacy_us:.3} us/op\n\
         - can_derive_flat_entries O(1) after:  {flat_o1_us:.4} us/op ({:.1}x faster)",
        full_summary_us / inc_edit_us.max(0.001),
        full_summary_us / inc_add_us.max(0.001),
        full_summary_us / inc_del_us.max(0.001),
        flat_legacy_us / flat_o1_us.max(0.0001),
    );
}
