use std::fs;
use std::io::Write as _;

use pqvcs_cli_core::ops::test_support::Fixture;
use pqvcs_kernel::history::EntryKind;

use super::{assert_scans_equivalent, scan_with_config, PARALLEL_MIN_ENTRIES};
use crate::wc::scan::{verify_wc_matches_state, GitWcRules};
use crate::wc::state::{
    fingerprint_of_path, mtime_ns, PathState, WcFingerprint, WcState, FAST_PATH_MARGIN_NS,
};
use crate::wc::test_support::{blob, root, setup, snap_report as snap, write};

/// Builds a per-record freshness report so a failing
/// [`verify_wc_matches_state`] assertion names the offending path and every
/// input that decided it instead of only reporting an opaque `false`.
fn verify_freshness_failures(f: &Fixture, state: &WcState) -> Vec<String> {
    let mut failures = Vec::new();
    for (path, rec) in state.records.iter() {
        let Ok(rel) = std::str::from_utf8(path) else {
            failures.push(format!("{path:?}: non-UTF-8 record path"));
            continue;
        };
        let abs = root(f).join(rel);
        let Ok(meta) = fs::symlink_metadata(&abs) else {
            failures.push(format!("{rel}: recorded but missing on disk"));
            continue;
        };
        if state.is_fresh_regular_file(rec, &abs, &meta) {
            continue;
        }
        let size = meta.len();
        let mtime = mtime_ns(&meta);
        failures.push(format!(
            "{rel}: on_disk(kind={:?} size={size} mtime_ns={mtime}) \
             recorded(size={} mtime_ns={}) written_ms={} may_be_fresh={} \
             recorded_fingerprint={:?} current_fingerprint={:?}",
            pqvcs_cli_core::helpers::classify_metadata_at(&abs, &meta),
            rec.size,
            rec.mtime_ns,
            state.written_ms,
            state.may_be_fresh(rec, size, mtime),
            rec.fingerprint,
            fingerprint_of_path(&abs),
        ));
    }
    failures
}

#[test]
fn same_size_same_mtime_replacement_detected_by_serial_parallel_and_verify() {
    let mut f = setup();
    write(&f, "a/sibling.txt", b"sibling-a");
    write(&f, "b/sibling.txt", b"sibling-b");
    write(&f, "dir/target.txt", b"original-1234567");
    let abs = root(&f).join("dir").join("target.txt");
    let orig_meta = fs::symlink_metadata(&abs).unwrap();
    let orig_mtime = orig_meta.modified().unwrap();
    let orig_mtime_ns = mtime_ns(&orig_meta);

    // First snapshot records dir/target.txt with its platform fingerprint.
    let report = snap(&mut f);
    assert!(report.op.is_some());
    let mut saved = WcState::load(&f.repo).unwrap();
    let orig_rec = saved.records.get(&b"dir/target.txt"[..]).unwrap().clone();
    let orig_fp = orig_rec
        .fingerprint
        .expect("regular file record must have a platform fingerprint");
    #[cfg(windows)]
    assert!(matches!(orig_fp, WcFingerprint::Windows { .. }));
    #[cfg(unix)]
    assert!(matches!(orig_fp, WcFingerprint::Unix { .. }));
    let PathState::Normal(orig_entry) = &orig_rec.state else {
        panic!("expected normal record for dir/target.txt");
    };
    let orig_id = orig_entry.target.clone();

    // Advance written_ms past FAST_PATH_MARGIN_NS so the cached records are fresh
    // before replacement.
    let max_mtime_ns = saved
        .records
        .values()
        .map(|r| r.mtime_ns)
        .max()
        .unwrap_or(orig_mtime_ns);
    let settled_ms = max_mtime_ns.saturating_add(FAST_PATH_MARGIN_NS) / 1_000_000 + 5_000;
    saved.written_ms = saved.written_ms.max(settled_ms);
    assert!(saved.is_fresh(&orig_rec, orig_rec.size, orig_rec.mtime_ns, Some(orig_fp)));
    saved.save(&f.repo).unwrap();
    let fresh = verify_wc_matches_state(&f.repo, &saved, &GitWcRules::default()).unwrap();
    assert!(
        fresh,
        "unchanged settled working copy must verify as fresh; per-record failures: {:#?}",
        verify_freshness_failures(&f, &saved)
    );

    // Replace dir/target.txt with different bytes of the exact same size and mtime
    // via a fresh file + atomic rename so the platform file identity changes.
    let replacement = b"REPLACED-7654321";
    assert_eq!(replacement.len() as u64, orig_rec.size);
    let tmp = root(&f).join("dir").join(".target-replacement.tmp");
    let mut tmp_file = fs::File::create(&tmp).unwrap();
    tmp_file.write_all(replacement).unwrap();
    tmp_file.set_modified(orig_mtime).unwrap();
    drop(tmp_file);
    pqvcs_kernel::atomic_rename::rename_with_retry(&tmp, &abs).unwrap();

    let new_meta = fs::symlink_metadata(&abs).unwrap();
    assert_eq!(new_meta.len(), orig_rec.size);
    assert_eq!(mtime_ns(&new_meta), orig_mtime_ns);
    let new_fp = fingerprint_of_path(&abs);
    assert_ne!(
        new_fp,
        Some(orig_fp),
        "atomic replacement must change platform file identity"
    );

    // 1. Fast stat verifier must detect the replacement and return false.
    assert!(
        !verify_wc_matches_state(&f.repo, &saved, &GitWcRules::default()).unwrap(),
        "verify_wc_matches_state must reject same-size, same-mtime replacement"
    );

    let expected_id = blob(&f, replacement);
    assert_ne!(expected_id, orig_id);

    // 2. Sequential scan must rehash the file and produce the new ObjectId.
    let (serial, serial_bg) = scan_with_config(&f, &[], 1, PARALLEL_MIN_ENTRIES);
    assert_eq!(serial_bg, 0);
    assert!(
        serial.changed.is_some(),
        "sequential scan must detect same-size, same-mtime replacement"
    );
    let serial_rec = serial.state.records.get(&b"dir/target.txt"[..]).unwrap();
    assert_eq!(
        serial_rec.state.entry_ref(),
        Some((EntryKind::File, &expected_id))
    );
    assert_eq!(serial_rec.fingerprint, new_fp);

    // 3. Parallel scan must also rehash the file and produce the new ObjectId.
    let (parallel, par_bg) = scan_with_config(&f, &[], 2, 1);
    assert!(
        par_bg >= 1,
        "expected parallel scan to spawn worker threads"
    );
    assert!(
        parallel.changed.is_some(),
        "parallel scan must detect same-size, same-mtime replacement"
    );
    let parallel_rec = parallel.state.records.get(&b"dir/target.txt"[..]).unwrap();
    assert_eq!(
        parallel_rec.state.entry_ref(),
        Some((EntryKind::File, &expected_id))
    );
    assert_eq!(parallel_rec.fingerprint, new_fp);
    assert_scans_equivalent(&serial, &parallel);
}
