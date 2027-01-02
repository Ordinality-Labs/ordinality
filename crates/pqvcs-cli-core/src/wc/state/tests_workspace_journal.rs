use std::fs;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::EntryKind;

use super::journal::{
    encode_frame, encode_header, replay_journal, replay_journal_filtered, JOURNAL_MAX_FRAMES,
};
use super::tests::populated_state;
use super::{
    journal_path, path, reason, Entry, PathState, WcRecord, WcRecords, WcState, WcStateDelta,
    FILE_NAME, JOURNAL_FILE_NAME,
};
use crate::ops::test_support::TestDir;
use crate::repo::Repo;
use crate::wc::portable::NameFolding;
use crate::wc::tree::TreeStats;

#[test]
fn secondary_workspace_journal_path_and_save_with_delta_stay_in_workspace_dir() {
    let primary_root = TestDir::new();
    let primary_repo = Repo::init(
        &primary_root.0,
        HashAlgorithm::Sha384,
        pqvcs_kernel::crypto::Profile::Default,
    )
    .unwrap();
    let primary_ord = primary_repo.dir().to_path_buf();
    let primary_state = populated_state(60, 1_000);
    primary_state.save(&primary_repo).unwrap();
    let primary_base_bytes = fs::read(path(&primary_repo)).unwrap();
    assert!(!journal_path(&primary_repo).exists());

    let ws2_root = TestDir::new();
    let dummy_rev = ObjectId::of_encoded(HashAlgorithm::Sha384, b"ws2-rev");
    let ws2_repo =
        Repo::init_secondary_workspace(&ws2_root.0, "ws2", &primary_ord, &dummy_rev).unwrap();

    assert_eq!(path(&ws2_repo), ws2_repo.workspace_dir().join(FILE_NAME));
    assert_eq!(
        journal_path(&ws2_repo),
        ws2_repo.workspace_dir().join(JOURNAL_FILE_NAME)
    );
    assert_ne!(journal_path(&ws2_repo), primary_ord.join(JOURNAL_FILE_NAME));

    let ws2_base = populated_state(60, 2_000);
    ws2_base.save(&ws2_repo).unwrap();
    let ws2_base_bytes = fs::read(path(&ws2_repo)).unwrap();

    let mut ws2_loaded = WcState::load(&ws2_repo).unwrap();
    assert!(ws2_loaded.has_on_disk_base());
    assert!(!WcState::default().has_on_disk_base());
    let delta = WcStateDelta::TimestampOnly { written_ms: 3_000 };
    ws2_loaded.written_ms = 3_000;
    ws2_loaded.save_with_delta(&ws2_repo, Some(&delta)).unwrap();

    assert!(journal_path(&ws2_repo).exists());
    assert!(!primary_ord.join(JOURNAL_FILE_NAME).exists());
    assert_eq!(fs::read(path(&ws2_repo)).unwrap(), ws2_base_bytes);
    assert_eq!(fs::read(path(&primary_repo)).unwrap(), primary_base_bytes);
    assert_eq!(WcState::load(&ws2_repo).unwrap(), ws2_loaded);
    assert_eq!(WcState::load(&primary_repo).unwrap(), primary_state);
}

#[test]
fn journal_creation_after_journal_less_load_resolves_base_crc_lazily() {
    let dir = TestDir::new();
    let base_path = dir.0.join(FILE_NAME);
    let jpath = dir.0.join(JOURNAL_FILE_NAME);

    let initial = populated_state(60, 10_000);
    initial.save_to(&dir.0).unwrap();
    let base_bytes = fs::read(&base_path).unwrap();
    let expected_crc = pqvcs_kernel::crc32c(&base_bytes);

    let mut loaded = WcState::load_from(&base_path).unwrap();
    assert_eq!(loaded, initial);
    assert_eq!(
        loaded.journal_meta.and_then(|meta| meta.base_crc32c),
        None,
        "journal-less load must defer base CRC32C computation"
    );

    let delta = WcStateDelta::TimestampOnly { written_ms: 12_000 };
    loaded.written_ms = 12_000;
    loaded.save_with_delta_to(&dir.0, Some(&delta)).unwrap();

    assert!(jpath.exists(), "first delta must create journal");
    assert_eq!(fs::read(&base_path).unwrap(), base_bytes, "base untouched");
    assert_eq!(
        loaded.journal_meta.and_then(|meta| meta.base_crc32c),
        Some(expected_crc),
        "first delta must cache lazily computed base CRC32C"
    );

    let reloaded = WcState::load_from(&base_path).unwrap();
    assert_eq!(reloaded, loaded);
    assert_eq!(
        reloaded.journal_meta.and_then(|meta| meta.base_crc32c),
        Some(expected_crc),
        "load with active journal must compute and store base CRC32C"
    );
}

#[test]
fn first_delta_falls_back_to_compaction_when_base_missing_or_resized() {
    // 1. Base file disappears before the first delta.
    let dir = TestDir::new();
    let base_path = dir.0.join(FILE_NAME);
    let jpath = dir.0.join(JOURNAL_FILE_NAME);

    let initial = populated_state(60, 10_000);
    initial.save_to(&dir.0).unwrap();
    let mut loaded = WcState::load_from(&base_path).unwrap();
    assert_eq!(loaded.journal_meta.and_then(|m| m.base_crc32c), None);

    fs::remove_file(&base_path).unwrap();
    let delta = WcStateDelta::TimestampOnly { written_ms: 15_000 };
    loaded.written_ms = 15_000;
    loaded.save_with_delta_to(&dir.0, Some(&delta)).unwrap();

    assert!(base_path.exists(), "fallback compaction must recreate base");
    assert!(
        !jpath.exists(),
        "fallback compaction must not leave journal"
    );
    assert_eq!(
        loaded.journal_meta.and_then(|m| m.base_crc32c),
        None,
        "compacted base leaves base_crc32c deferred"
    );
    assert_eq!(WcState::load_from(&base_path).unwrap(), loaded);

    // 2. Base file is replaced with a different length before the first delta.
    let dir2 = TestDir::new();
    let base_path2 = dir2.0.join(FILE_NAME);
    let jpath2 = dir2.0.join(JOURNAL_FILE_NAME);

    initial.save_to(&dir2.0).unwrap();
    let mut loaded2 = WcState::load_from(&base_path2).unwrap();
    assert_eq!(loaded2.journal_meta.and_then(|m| m.base_crc32c), None);

    let resized_base = populated_state(10, 11_000);
    resized_base.save_to(&dir2.0).unwrap();
    assert_ne!(
        fs::metadata(&base_path2).unwrap().len(),
        loaded2.journal_meta.unwrap().base_len
    );

    let delta2 = WcStateDelta::TimestampOnly { written_ms: 16_000 };
    loaded2.written_ms = 16_000;
    loaded2.save_with_delta_to(&dir2.0, Some(&delta2)).unwrap();

    assert!(!jpath2.exists(), "resized base must trigger compaction");
    assert_eq!(loaded2.journal_meta.and_then(|m| m.base_crc32c), None);
    assert_eq!(WcState::load_from(&base_path2).unwrap(), loaded2);
}

fn test_id(seed: &[u8]) -> ObjectId {
    ObjectId::of_encoded(HashAlgorithm::Sha384, seed)
}

fn normal_rec(seed: &[u8], size: u64, mtime_ns: u64) -> WcRecord {
    WcRecord {
        state: PathState::Normal(Entry {
            kind: EntryKind::File,
            target: test_id(seed),
        }),
        size,
        mtime_ns,
        fingerprint: None,
    }
}

fn unmaterialized_dir_rec(seed: &[u8]) -> WcRecord {
    WcRecord {
        state: PathState::Unmaterialized {
            entry: Entry {
                kind: EntryKind::Directory,
                target: test_id(seed),
            },
            reason: reason::KIND_MISMATCH.to_vec(),
        },
        size: 0,
        mtime_ns: 0,
        fingerprint: None,
    }
}

fn apply_deltas_sequentially(base: &WcState, deltas: &[WcStateDelta]) -> WcState {
    let mut state = base.clone();
    for delta in deltas {
        match delta {
            WcStateDelta::TimestampOnly { written_ms } => {
                state.written_ms = *written_ms;
            }
            WcStateDelta::Records {
                written_ms,
                upserts,
                deletes,
                base_tree,
                summary_flags,
                base_tree_stats,
            } => {
                state.written_ms = *written_ms;
                if !upserts.is_empty() || !deletes.is_empty() {
                    state.records.apply_delta_trusted(upserts, deletes);
                }
                state.set_base_tree_with_stats(base_tree.clone(), *summary_flags, *base_tree_stats);
            }
        }
    }
    state
}

fn build_journal_bytes(
    base_len: u64,
    base_written_ms: u64,
    base_crc32c: u32,
    deltas: &[WcStateDelta],
) -> Vec<u8> {
    let mut out = encode_header(base_len, base_written_ms, base_crc32c).to_vec();
    for delta in deltas {
        out.extend_from_slice(&encode_frame(delta).unwrap());
    }
    out
}

fn assert_strictly_sorted(records: &WcRecords) {
    let mut prev: Option<&[u8]> = None;
    for path in records.keys() {
        if let Some(p) = prev {
            assert!(p < path, "records not strictly sorted: {p:?} >= {path:?}");
        }
        prev = Some(path);
    }
}

#[test]
fn coalesced_replay_matches_sequential_apply_delta_trusted_byte_for_byte() {
    let mut base = populated_state(40, 1_000);
    let tree0 = test_id(b"tree0");
    let stats0 = TreeStats::from_verified_parts(40, 1_000, 3).unwrap();
    base.set_base_tree_with_stats(Some(tree0), WcState::FLAG_EXTENDED_SUMMARY, Some(stats0));

    let tree1 = test_id(b"tree1");
    let stats1 = TreeStats::from_verified_parts_with_exact(42, 1_100, 4, false).unwrap();
    let tree2 = test_id(b"tree2");
    let stats2 = TreeStats::from_verified_parts_with_exact(41, 1_050, 4, true).unwrap();

    let deltas = vec![
        // Frame 1: upsert new path, modify existing path, delete existing path, set upper-bound stats.
        WcStateDelta::Records {
            written_ms: 2_000,
            upserts: vec![
                (b"new/alpha.rs".to_vec(), normal_rec(b"a1", 10, 100)),
                (b"new/beta.rs".to_vec(), normal_rec(b"b1", 20, 200)),
                (
                    b"src/mod_0000/file_0000.rs".to_vec(),
                    normal_rec(b"f0-v2", 30, 300),
                ),
            ],
            deletes: vec![b"src/mod_0000/file_0001.rs".to_vec()],
            base_tree: Some(tree1),
            summary_flags: WcState::FLAG_EXTENDED_SUMMARY | WcState::FLAG_HAS_EMPTY_DIRS,
            base_tree_stats: Some(stats1),
        },
        // Frame 2: delete earlier upsert (new/alpha.rs), re-upsert earlier delete (file_0001.rs),
        // modify new/beta.rs, and test same-frame delete+upsert precedence on file_0002.rs.
        WcStateDelta::Records {
            written_ms: 3_000,
            upserts: vec![
                (b"new/beta.rs".to_vec(), normal_rec(b"b2", 25, 250)),
                (
                    b"src/mod_0000/file_0001.rs".to_vec(),
                    normal_rec(b"f1-readded", 40, 400),
                ),
                (
                    b"src/mod_0000/file_0002.rs".to_vec(),
                    normal_rec(b"f2-same-frame-win", 50, 500),
                ),
            ],
            deletes: vec![
                b"new/alpha.rs".to_vec(),
                b"src/mod_0000/file_0000.rs".to_vec(),
                b"src/mod_0000/file_0002.rs".to_vec(),
            ],
            base_tree: Some(tree2),
            summary_flags: WcState::FLAG_EXTENDED_SUMMARY,
            base_tree_stats: Some(stats2),
        },
        // Frame 3: TimestampOnly must update written_ms while preserving tree2 + stats2.
        WcStateDelta::TimestampOnly { written_ms: 4_000 },
        // Frame 4: re-upsert new/alpha.rs after frame 2 deleted it; clear base_tree.
        WcStateDelta::Records {
            written_ms: 5_000,
            upserts: vec![(b"new/alpha.rs".to_vec(), normal_rec(b"a3", 99, 999))],
            deletes: vec![b"new/beta.rs".to_vec()],
            base_tree: None,
            summary_flags: 0,
            base_tree_stats: None,
        },
        // Frame 5: trailing TimestampOnly after cleared base_tree.
        WcStateDelta::TimestampOnly { written_ms: 6_000 },
    ];

    let expected = apply_deltas_sequentially(&base, &deltas);
    let jbytes = build_journal_bytes(1234, base.written_ms, 0xDEAD_BEEF, &deltas);

    let mut actual = base.clone();
    WcRecords::reset_apply_delta_trusted_count();
    let replay = replay_journal(&mut actual, 1234, base.written_ms, 0xDEAD_BEEF, &jbytes)
        .unwrap()
        .unwrap();
    assert_eq!(replay.frames, deltas.len());
    assert!(!replay.truncated_tail);
    assert_eq!(WcRecords::apply_delta_trusted_count(), 1);
    assert_strictly_sorted(&actual.records);
    assert_eq!(actual, expected);
    assert_eq!(actual.encode().unwrap(), expected.encode().unwrap());
    assert_eq!(actual.base_tree, None);
    assert_eq!(actual.written_ms, 6_000);
}

#[test]
fn coalesced_scoped_replay_preserves_unmaterialized_ancestors_and_prior_frame_deletes() {
    let dir = TestDir::new();
    let base_path = dir.0.join(FILE_NAME);
    let jpath = dir.0.join(JOURNAL_FILE_NAME);

    let mut base = populated_state(80, 1_000);
    base.records
        .insert(b"pkg".to_vec(), unmaterialized_dir_rec(b"pkg-dir"));
    base.records
        .insert(b"pkg/sub/keep.rs".to_vec(), normal_rec(b"keep", 11, 100));
    base.records
        .insert(b"other/drop.rs".to_vec(), normal_rec(b"other", 12, 100));
    base.save_to(&dir.0).unwrap();
    let base_bytes = fs::read(&base_path).unwrap();
    let base_crc = pqvcs_kernel::crc32c(&base_bytes);

    let deltas = vec![
        // Frame 1: add in-scope path, add out-of-scope path, update Unmaterialized ancestor.
        WcStateDelta::Records {
            written_ms: 2_000,
            upserts: vec![
                (
                    b"pkg/sub/ephemeral.rs".to_vec(),
                    normal_rec(b"eph", 21, 200),
                ),
                (b"pkg/sub/added.rs".to_vec(), normal_rec(b"add", 22, 200)),
                (b"other/new.rs".to_vec(), normal_rec(b"other-new", 23, 200)),
                (b"pkg/sub".to_vec(), unmaterialized_dir_rec(b"pkg-sub-dir")),
            ],
            deletes: vec![b"pkg/sub/keep.rs".to_vec()],
            base_tree: None,
            summary_flags: 0,
            base_tree_stats: None,
        },
        // Frame 2: delete path added in frame 1 (pkg/sub/ephemeral.rs), delete ancestor pkg,
        // and re-upsert pkg/sub/keep.rs.
        WcStateDelta::Records {
            written_ms: 3_000,
            upserts: vec![(b"pkg/sub/keep.rs".to_vec(), normal_rec(b"keep-v2", 31, 300))],
            deletes: vec![
                b"pkg/sub/ephemeral.rs".to_vec(),
                b"pkg".to_vec(),
                b"other/new.rs".to_vec(),
            ],
            base_tree: None,
            summary_flags: 0,
            base_tree_stats: None,
        },
    ];

    let jbytes = build_journal_bytes(base_bytes.len() as u64, base.written_ms, base_crc, &deltas);
    fs::write(&jpath, &jbytes).unwrap();

    let scope = vec![b"pkg/sub".to_vec()];
    WcRecords::reset_apply_delta_trusted_count();
    let scoped = WcState::load_scoped_from_optional(&base_path, &scope, NameFolding::default())
        .unwrap()
        .unwrap();
    assert!(WcRecords::apply_delta_trusted_count() <= 1);
    assert_strictly_sorted(&scoped.records);

    assert!(scoped.records.get(b"pkg".as_slice()).is_none());
    assert!(scoped.records.get(b"pkg/sub".as_slice()).is_some());
    assert!(scoped
        .records
        .get(b"pkg/sub/ephemeral.rs".as_slice())
        .is_none());
    assert_eq!(
        scoped.records.get(b"pkg/sub/added.rs".as_slice()),
        Some(&normal_rec(b"add", 22, 200))
    );
    assert_eq!(
        scoped.records.get(b"pkg/sub/keep.rs".as_slice()),
        Some(&normal_rec(b"keep-v2", 31, 300))
    );
    assert!(scoped.records.get(b"other/drop.rs".as_slice()).is_none());
    assert!(scoped.records.get(b"other/new.rs".as_slice()).is_none());
    assert_eq!(scoped.written_ms, 3_000);

    // Custom filter where include_record(path, 2) is false for a path upserted with code == 1
    // in frame 1 and deleted in frame 2: the coalescing map must still cancel frame 1's upsert.
    let mut custom_state = WcState::new(1_000);
    let custom_deltas = vec![
        WcStateDelta::Records {
            written_ms: 2_000,
            upserts: vec![(b"only-normal.rs".to_vec(), normal_rec(b"on1", 10, 100))],
            deletes: Vec::new(),
            base_tree: None,
            summary_flags: 0,
            base_tree_stats: None,
        },
        WcStateDelta::Records {
            written_ms: 3_000,
            upserts: Vec::new(),
            deletes: vec![b"only-normal.rs".to_vec()],
            base_tree: None,
            summary_flags: 0,
            base_tree_stats: None,
        },
    ];
    let custom_jbytes = build_journal_bytes(100, 1_000, 7, &custom_deltas);
    WcRecords::reset_apply_delta_trusted_count();
    replay_journal_filtered(
        &mut custom_state,
        100,
        1_000,
        7,
        &custom_jbytes,
        |_, code| code == 1,
    )
    .unwrap()
    .unwrap();
    assert!(custom_state.records.is_empty());
    assert_eq!(custom_state.written_ms, 3_000);
    assert_eq!(WcRecords::apply_delta_trusted_count(), 0);
}

#[test]
fn coalesced_replay_crash_recovery_and_no_partial_mutation_on_error() {
    let base = populated_state(30, 1_000);
    let tree1 = test_id(b"crash-t1");
    let tree2 = test_id(b"crash-t2");
    let deltas = [
        WcStateDelta::Records {
            written_ms: 2_000,
            upserts: vec![(b"c/one.rs".to_vec(), normal_rec(b"c1", 1, 10))],
            deletes: vec![b"src/mod_0000/file_0000.rs".to_vec()],
            base_tree: Some(tree1),
            summary_flags: WcState::FLAG_EXTENDED_SUMMARY,
            base_tree_stats: None,
        },
        WcStateDelta::Records {
            written_ms: 3_000,
            upserts: vec![(b"c/two.rs".to_vec(), normal_rec(b"c2", 2, 20))],
            deletes: Vec::new(),
            base_tree: Some(tree2),
            summary_flags: WcState::FLAG_EXTENDED_SUMMARY,
            base_tree_stats: None,
        },
        WcStateDelta::Records {
            written_ms: 4_000,
            upserts: vec![(b"c/three.rs".to_vec(), normal_rec(b"c3", 3, 30))],
            deletes: vec![b"c/one.rs".to_vec()],
            base_tree: None,
            summary_flags: 0,
            base_tree_stats: None,
        },
    ];

    let hdr = encode_header(500, base.written_ms, 42);
    let f1 = encode_frame(&deltas[0]).unwrap();
    let f2 = encode_frame(&deltas[1]).unwrap();
    let f3 = encode_frame(&deltas[2]).unwrap();
    let mut full = Vec::new();
    full.extend_from_slice(&hdr);
    full.extend_from_slice(&f1);
    full.extend_from_slice(&f2);
    full.extend_from_slice(&f3);

    let after_two = apply_deltas_sequentially(&base, &deltas[..2]);
    let f2_end = hdr.len().saturating_add(f1.len()).saturating_add(f2.len());

    // Truncated final frame commits frames 1..=2 in one merge with truncated_tail == true.
    let truncated = &full[..f2_end.saturating_add(5)];
    let mut recovered = base.clone();
    WcRecords::reset_apply_delta_trusted_count();
    let rep = replay_journal(&mut recovered, 500, base.written_ms, 42, truncated)
        .unwrap()
        .unwrap();
    assert!(rep.truncated_tail);
    assert_eq!(rep.frames, 2);
    assert_eq!(WcRecords::apply_delta_trusted_count(), 1);
    assert_eq!(recovered, after_two);

    // Mid-journal checksum corruption in frame 2 returns Err without mutating `state`.
    let mut mid_corrupt = full.clone();
    let f2_crc_byte = f2_end.saturating_sub(1);
    if let Some(b) = mid_corrupt.get_mut(f2_crc_byte) {
        *b ^= 0xFF;
    }
    let mut untouched = base.clone();
    assert!(replay_journal(&mut untouched, 500, base.written_ms, 42, &mid_corrupt).is_err());
    assert_eq!(
        untouched, base,
        "mid-journal checksum error must not leave partial mutations"
    );

    // Invalid payload inside a checksum-valid frame 2 returns Err without mutating `state`.
    let mut bad_frame = Vec::new();
    bad_frame.extend_from_slice(&1u32.to_be_bytes());
    bad_frame.push(99u8);
    let bad_crc = pqvcs_kernel::crc32c(&bad_frame);
    bad_frame.extend_from_slice(&bad_crc.to_be_bytes());
    let mut bad_payload = Vec::new();
    bad_payload.extend_from_slice(&hdr);
    bad_payload.extend_from_slice(&f1);
    bad_payload.extend_from_slice(&bad_frame);
    let mut untouched2 = base.clone();
    assert!(replay_journal(&mut untouched2, 500, base.written_ms, 42, &bad_payload).is_err());
    assert_eq!(
        untouched2, base,
        "invalid payload in later frame must not leave partial mutations"
    );
}

#[test]
fn replay_256_frames_small_and_large_deltas_invokes_apply_delta_trusted_at_most_once() {
    let base = populated_state(200, 1_000);

    // Case 1: 256 frames touching <= 16 unique paths (small net delta path).
    let mut small_deltas = Vec::with_capacity(JOURNAL_MAX_FRAMES);
    for i in 0..JOURNAL_MAX_FRAMES {
        let slot = i % 8;
        let path = format!("hot/file_{slot:02}.rs").into_bytes();
        let written_ms = 2_000u64.saturating_add(i as u64);
        let delta = if i % 5 == 4 {
            WcStateDelta::Records {
                written_ms,
                upserts: Vec::new(),
                deletes: vec![path],
                base_tree: None,
                summary_flags: 0,
                base_tree_stats: None,
            }
        } else {
            let seed = format!("small-{i}");
            WcStateDelta::Records {
                written_ms,
                upserts: vec![(path, normal_rec(seed.as_bytes(), i as u64, written_ms))],
                deletes: Vec::new(),
                base_tree: None,
                summary_flags: 0,
                base_tree_stats: None,
            }
        };
        small_deltas.push(delta);
    }
    let expected_small = apply_deltas_sequentially(&base, &small_deltas);
    let small_jbytes = build_journal_bytes(9_000, base.written_ms, 101, &small_deltas);
    let mut actual_small = base.clone();
    WcRecords::reset_apply_delta_trusted_count();
    let rep_small = replay_journal(
        &mut actual_small,
        9_000,
        base.written_ms,
        101,
        &small_jbytes,
    )
    .unwrap()
    .unwrap();
    assert_eq!(rep_small.frames, JOURNAL_MAX_FRAMES);
    assert_eq!(WcRecords::apply_delta_trusted_count(), 1);
    assert_strictly_sorted(&actual_small.records);
    assert_eq!(actual_small, expected_small);
    assert_eq!(
        actual_small.encode().unwrap(),
        expected_small.encode().unwrap()
    );

    // Case 2: 256 frames touching > 16 unique paths (large net delta arena-merge path).
    let mut large_deltas = Vec::with_capacity(JOURNAL_MAX_FRAMES);
    for i in 0..JOURNAL_MAX_FRAMES {
        let written_ms = 5_000u64.saturating_add(i as u64);
        let add_path = format!("bulk/new_{i:03}.rs").into_bytes();
        let seed = format!("large-{i}");
        let deletes = if i < 100 {
            let mod_idx = i / 10;
            vec![format!("src/mod_{mod_idx:04}/file_{i:04}.rs").into_bytes()]
        } else {
            Vec::new()
        };
        large_deltas.push(WcStateDelta::Records {
            written_ms,
            upserts: vec![(add_path, normal_rec(seed.as_bytes(), i as u64, written_ms))],
            deletes,
            base_tree: None,
            summary_flags: 0,
            base_tree_stats: None,
        });
    }
    let expected_large = apply_deltas_sequentially(&base, &large_deltas);
    let large_jbytes = build_journal_bytes(9_000, base.written_ms, 202, &large_deltas);
    let mut actual_large = base.clone();
    WcRecords::reset_apply_delta_trusted_count();
    let rep_large = replay_journal(
        &mut actual_large,
        9_000,
        base.written_ms,
        202,
        &large_jbytes,
    )
    .unwrap()
    .unwrap();
    assert_eq!(rep_large.frames, JOURNAL_MAX_FRAMES);
    assert_eq!(WcRecords::apply_delta_trusted_count(), 1);
    assert_strictly_sorted(&actual_large.records);
    assert_eq!(actual_large, expected_large);
    assert_eq!(
        actual_large.encode().unwrap(),
        expected_large.encode().unwrap()
    );
}

#[test]
fn save_to_and_full_compaction_reload_equivalently_and_reuse_stale_journal_crc() {
    let dir = TestDir::new();
    let base_path = dir.0.join(FILE_NAME);
    let jpath = dir.0.join(JOURNAL_FILE_NAME);

    // Full save_to reload equivalence without journal.
    let mut state = populated_state(60, 1_000);
    state.save_to(&dir.0).unwrap();
    assert!(!jpath.exists());
    assert_eq!(WcState::load_from(&base_path).unwrap(), state);

    // save_with_delta_to(..., None) compacts without computing base_crc32c,
    // and a subsequent delta lazily hashes the compacted base.
    state.written_ms = 2_000;
    state.save_with_delta_to(&dir.0, None).unwrap();
    assert_eq!(state.journal_meta.and_then(|m| m.base_crc32c), None);
    let base_bytes = fs::read(&base_path).unwrap();
    let expected_crc = pqvcs_kernel::crc32c(&base_bytes);

    let delta = WcStateDelta::TimestampOnly { written_ms: 3_000 };
    state.written_ms = 3_000;
    state.save_with_delta_to(&dir.0, Some(&delta)).unwrap();
    assert!(jpath.exists());
    assert_eq!(
        state.journal_meta.and_then(|m| m.base_crc32c),
        Some(expected_crc)
    );
    assert_eq!(WcState::load_from(&base_path).unwrap(), state);

    // Stale journal on disk during load computes Some(crc) for the current base
    // and reuses it on the next delta.
    let stale_journal = fs::read(&jpath).unwrap();
    let g2 = populated_state(60, 5_000);
    g2.save_to(&dir.0).unwrap();
    let g2_crc = pqvcs_kernel::crc32c(&fs::read(&base_path).unwrap());
    fs::write(&jpath, &stale_journal).unwrap();

    let mut loaded_g2 = WcState::load_from(&base_path).unwrap();
    assert_eq!(loaded_g2, g2);
    assert_eq!(
        loaded_g2.journal_meta.and_then(|m| m.base_crc32c),
        Some(g2_crc)
    );
    let delta_g2 = WcStateDelta::TimestampOnly { written_ms: 6_000 };
    loaded_g2.written_ms = 6_000;
    loaded_g2
        .save_with_delta_to(&dir.0, Some(&delta_g2))
        .unwrap();
    assert_eq!(WcState::load_from(&base_path).unwrap(), loaded_g2);
}
