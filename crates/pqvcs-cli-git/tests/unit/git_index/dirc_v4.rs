//! Unit tests for DIRC v4 prefix-compressed index decoding, encoding,
//! version preservation, in-place stat refresh, Git interoperability, and
//! corrupt/edge-case rejection.

use std::fs;
use std::time::{Duration, SystemTime};

use pqvcs_cli_git::git::index::dirc;
use pqvcs_cli_git::git::index::refresh::{refresh_zeroed_entries, TargetedRefresh};
use pqvcs_cli_git::git::index::{
    capture_staged_once_in_session, reset_to_head_in_session, IndexSession,
};
use pqvcs_cli_git::git::objects::CatFile;
use pqvcs_kernel::git::{git_index_checksum, ObjectFormat};

use super::{
    empty_tree, find_git, git_ok, head_id, head_tree, init_scratch, isolate_git_env, logging_git,
    mark_with, output_text, run_git, snapshot_index, test_config, write_tree, CaptureOutcome,
    EnvGuard, GitConfig, HashAlgorithm, MarkOutcome, Profile, Repo, ResetOutcome, ResetTarget,
    Scratch, FAST,
};

fn commit_path_bytes(scratch: &Scratch, rel: &str, bytes: &[u8]) {
    let target = scratch.work.join(rel);
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(&target, bytes).unwrap();
    git_ok(scratch, &["add", "--", rel]);
    git_ok(scratch, &["commit", "--quiet", "-m", rel]);
}

fn init_scratch_format(name: &str, format: ObjectFormat) -> Option<Scratch> {
    let scratch = Scratch::new(name);
    let format_arg = match format {
        ObjectFormat::Sha1 => "--object-format=sha1",
        ObjectFormat::Sha256 => "--object-format=sha256",
    };
    let init = run_git(
        &scratch,
        &["init", "--quiet", "--template=", format_arg, "-b", "main"],
    );
    if !init.status.success() {
        eprintln!("skipping Git-dependent {format:?} test: {init:?}");
        return None;
    }
    git_ok(&scratch, &["config", "--local", "core.autocrlf", "false"]);
    Some(scratch)
}

fn config_for_format(format: ObjectFormat, sparse_checkout: bool) -> GitConfig {
    let mut cfg = test_config(sparse_checkout);
    cfg.object_format = format;
    cfg
}

fn status_tracked(scratch: &Scratch) -> String {
    output_text(&git_ok(
        scratch,
        &["status", "--porcelain", "--untracked-files=no"],
    ))
}

fn ls_files_v(scratch: &Scratch) -> String {
    output_text(&git_ok(scratch, &["ls-files", "-v"]))
}

fn encode_varint(mut value: u64) -> Vec<u8> {
    let mut rev = vec![(value & 0x7F) as u8];
    value >>= 7;
    while value != 0 {
        value -= 1;
        rev.push(0x80 | ((value & 0x7F) as u8));
        value >>= 7;
    }
    rev.reverse();
    rev
}

type RawV4Entry = (u16, Option<u16>, Vec<u8>, Vec<u8>);

/// Builds a synthetic DIRC v4 buffer from raw per-entry `(flags, extended_flags,
/// varint_bytes, suffix_with_optional_nul)` payloads and appends a valid
/// trailing checksum.
fn build_raw_v4(format: ObjectFormat, entries: &[RawV4Entry]) -> Vec<u8> {
    let oid_len = format.digest_len();
    let mut out = Vec::new();
    out.extend_from_slice(b"DIRC");
    out.extend_from_slice(&4u32.to_be_bytes());
    out.extend_from_slice(&(entries.len() as u32).to_be_bytes());
    for (idx, (flags, ext, varint, suffix)) in entries.iter().enumerate() {
        // 40-byte stat+mode block (mode = 0o100644 at offset +24).
        out.extend_from_slice(&[0u8; 24]);
        out.extend_from_slice(&0o100644u32.to_be_bytes());
        out.extend_from_slice(&[0u8; 12]);
        // Distinct non-zero OID per entry.
        let mut oid = vec![0x11u8; oid_len];
        oid[0] = (idx as u8).wrapping_add(1);
        out.extend_from_slice(&oid);
        out.extend_from_slice(&flags.to_be_bytes());
        if let Some(ext_flags) = ext {
            out.extend_from_slice(&ext_flags.to_be_bytes());
        }
        out.extend_from_slice(varint);
        out.extend_from_slice(suffix);
    }
    let checksum = git_index_checksum(format, &out);
    out.extend_from_slice(&checksum);
    out
}

#[test]
fn dirc_v4_roundtrip_git_interop_sha1_and_sha256() {
    for (format, name) in [
        (ObjectFormat::Sha1, "dirc-v4-sha1"),
        (ObjectFormat::Sha256, "dirc-v4-sha256"),
    ] {
        let Some(scratch) = init_scratch_format(name, format) else {
            continue;
        };
        git_ok(&scratch, &["config", "--local", "index.version", "4"]);

        // Exercise shared prefixes, multi-byte strip_len varint (>= 128 bytes),
        // and empty shared prefix (strip_len == prev_path.len()).
        let deep_a = format!(
            "a/{}/{}/leaf_a.txt",
            "seg1234567890".repeat(5),
            "sub0987654321".repeat(6)
        );
        let deep_b = format!(
            "a/{}/{}/leaf_b.txt",
            "seg1234567890".repeat(5),
            "sub0987654321".repeat(6)
        );
        assert!(
            deep_a.len() > 140,
            "deep path must exceed 128 bytes to force multi-byte varint on next unrelated path"
        );
        commit_path_bytes(&scratch, &deep_a, b"deep-a\n");
        commit_path_bytes(&scratch, &deep_b, b"deep-b\n");
        commit_path_bytes(&scratch, "b/normal.txt", b"normal\n");
        commit_path_bytes(&scratch, "z/empty_prefix.txt", b"empty-prefix\n");

        let head = head_id(&scratch);
        let tree = head_tree(&scratch);
        let raw_git_v4 = fs::read(scratch.git_dir().join("index")).unwrap();
        assert_eq!(&raw_git_v4[4..8], &4u32.to_be_bytes());

        // 1. Parse Git's native DIRC v4 index and verify paths + staged tree.
        let parsed = dirc::parse_dirc(format, &raw_git_v4).expect("parse native DIRC v4");
        let parsed_paths: Vec<&[u8]> = parsed.entries.iter().map(|e| e.path.as_ref()).collect();
        assert_eq!(
            parsed_paths,
            vec![
                deep_a.as_bytes(),
                deep_b.as_bytes(),
                b"b/normal.txt".as_slice(),
                b"z/empty_prefix.txt".as_slice(),
            ]
        );
        assert_eq!(
            dirc::compute_staged_tree(&parsed),
            Some(tree.clone()),
            "computed staged tree must match HEAD tree ({format:?})"
        );

        // 2. Rebuild via `build_replacement_index` and verify v4 is preserved
        // and accepted by real Git (`git status`, `git ls-files -v`, `git write-tree`).
        let Some(git) = find_git(&scratch) else {
            continue;
        };
        let expected = snapshot_index(&scratch.git_dir()).unwrap();
        let mut cat_file = None;
        let rebuilt = dirc::build_replacement_index(
            &git,
            format,
            &ResetTarget::Commit(head),
            &expected,
            Some(&tree),
            Some(&tree),
            &mut cat_file,
        )
        .expect("rebuild DIRC v4 index");
        assert_eq!(&rebuilt[4..8], &4u32.to_be_bytes());

        let reparsed = dirc::parse_dirc(format, &rebuilt).expect("reparse rebuilt DIRC v4");
        let reparsed_paths: Vec<&[u8]> = reparsed.entries.iter().map(|e| e.path.as_ref()).collect();
        assert_eq!(reparsed_paths, parsed_paths);

        fs::write(scratch.git_dir().join("index"), &rebuilt).unwrap();
        assert_eq!(status_tracked(&scratch), "");
        assert_eq!(write_tree(&scratch), tree);
        let verbose = ls_files_v(&scratch);
        for path in [
            &deep_a,
            &deep_b,
            &"b/normal.txt".to_owned(),
            &"z/empty_prefix.txt".to_owned(),
        ] {
            assert!(
                verbose.contains(&format!("H {path}")),
                "missing {path} in git ls-files -v ({format:?}):\n{verbose}"
            );
        }
    }
}

#[test]
fn dirc_v4_empty_index_and_long_paths_roundtrip() {
    // 1. Empty DIRC v4 index (0 entries) via build_replacement_index(ResetTarget::Empty).
    if let Some(scratch) = init_scratch("dirc-v4-empty") {
        git_ok(&scratch, &["config", "--local", "index.version", "4"]);
        commit_path_bytes(&scratch, "a.txt", b"hello\n");
        if let Some(git) = find_git(&scratch) {
            let expected = snapshot_index(&scratch.git_dir()).unwrap();
            let mut cat_file = None;
            let empty_v4 = dirc::build_replacement_index(
                &git,
                ObjectFormat::Sha1,
                &ResetTarget::Empty,
                &expected,
                None,
                None,
                &mut cat_file,
            )
            .expect("serialize empty DIRC v4");
            assert_eq!(&empty_v4[4..8], &4u32.to_be_bytes());
            assert_eq!(&empty_v4[8..12], &0u32.to_be_bytes());
            let parsed = dirc::parse_dirc(ObjectFormat::Sha1, &empty_v4).expect("parse empty v4");
            assert!(parsed.entries.is_empty());
            fs::write(scratch.git_dir().join("index"), &empty_v4).unwrap();
            assert_eq!(write_tree(&scratch), empty_tree(ObjectFormat::Sha1));
        }
    }

    // 2. Long paths (>= 4095 bytes, flags & 0x0FFF == 0x0FFF) with multi-byte
    // strip_len varint across SHA-1 and SHA-256.
    let prefix = format!("{}/", "d".repeat(200));
    let long_a = format!("{}{}a.txt", prefix.repeat(21), "x".repeat(10));
    let long_b = format!("{}{}b.txt", prefix.repeat(21), "x".repeat(10));
    let short_c = "z.txt".to_owned();
    assert!(long_a.len() >= 4095);
    assert!(long_b.len() >= 4095);

    for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
        let mut suffix_a = long_a.as_bytes().to_vec();
        suffix_a.push(0);
        let mut suffix_b = b"b.txt\0".to_vec();
        let mut suffix_c = short_c.as_bytes().to_vec();
        suffix_c.push(0);

        let raw = build_raw_v4(
            format,
            &[
                (0x0FFF, None, encode_varint(0), suffix_a),
                // Strip "a.txt" (5 bytes), append "b.txt\0".
                (
                    0x0FFF | 0x4000,
                    Some(0x4000),
                    encode_varint(5),
                    suffix_b.split_off(0),
                ),
                // Strip entire long_b (> 4200 bytes -> 2-byte varint), append "z.txt\0".
                (
                    short_c.len() as u16,
                    None,
                    encode_varint(long_b.len() as u64),
                    suffix_c,
                ),
            ],
        );
        let parsed = dirc::parse_dirc(format, &raw).expect("parse long-path DIRC v4");
        assert_eq!(parsed.entries.len(), 3);
        assert_eq!(parsed.entries[0].path.as_ref(), long_a.as_bytes());
        assert_eq!(parsed.entries[1].path.as_ref(), long_b.as_bytes());
        assert_eq!(parsed.entries[2].path.as_ref(), short_c.as_bytes());
        assert!(dirc::compute_staged_tree(&parsed).is_some());
    }
}

#[test]
fn dirc_v4_sparse_capture_reset_and_mark_zero_spawns() {
    let Some(scratch) = init_scratch("dirc-v4-sparse-zero-spawn") else {
        return;
    };
    git_ok(
        &scratch,
        &["config", "--local", "feature.manyFiles", "true"],
    );
    git_ok(&scratch, &["config", "--local", "index.skipHash", "false"]);
    commit_path_bytes(&scratch, "keep/a.txt", b"a1\n");
    commit_path_bytes(&scratch, "sparse_keep/s.txt", b"s1\n");
    commit_path_bytes(&scratch, "sparse_drop/d.txt", b"d1\n");
    let first_head = head_id(&scratch);
    let first_tree = head_tree(&scratch);

    fs::write(scratch.work.join("keep/a.txt"), b"a2\n").unwrap();
    git_ok(&scratch, &["rm", "-q", "sparse_drop/d.txt"]);
    git_ok(&scratch, &["add", "keep/a.txt"]);
    git_ok(&scratch, &["commit", "--quiet", "-m", "second"]);
    let second_head = head_id(&scratch);
    let second_tree = head_tree(&scratch);

    git_ok(
        &scratch,
        &["read-tree", "--reset", &hex::encode(first_head.bytes())],
    );
    git_ok(&scratch, &["update-index", "-q", "--refresh"]);
    git_ok(
        &scratch,
        &[
            "update-index",
            "--skip-worktree",
            "sparse_keep/s.txt",
            "sparse_drop/d.txt",
        ],
    );
    let _ = fs::remove_file(scratch.work.join("sparse_keep/s.txt"));
    let initial_raw = fs::read(scratch.git_dir().join("index")).unwrap();
    assert_eq!(
        &initial_raw[4..8],
        &4u32.to_be_bytes(),
        "feature.manyFiles=true must produce DIRC v4 index"
    );

    let repo = Repo::init(&scratch.work, HashAlgorithm::Sha384, Profile::Default).unwrap();

    let log = scratch.root.join("git-v4-zero-spawn.log");
    let Some((_bin_dir, shim)) = logging_git(&log) else {
        return;
    };
    let mut guard = EnvGuard::new();
    isolate_git_env(&mut guard, &scratch.home);
    guard.set("ORD_GIT", &shim);
    let Some(git) = find_git(&scratch) else {
        return;
    };
    let _ = fs::remove_file(&log);

    let cfg = config_for_format(ObjectFormat::Sha1, true);
    let mut session = IndexSession::new();
    let mut cat_file: Option<CatFile> = None;

    let captured = match capture_staged_once_in_session(
        &mut session,
        &git,
        Some(&first_tree),
        Some(&second_tree),
    )
    .unwrap()
    {
        CaptureOutcome::Clean(c) => c,
        other => panic!("expected clean capture on DIRC v4, got {other:?}"),
    };
    let outcome = reset_to_head_in_session(
        &mut session,
        &git,
        &cfg,
        &ResetTarget::Commit(second_head),
        &captured.snapshot,
        Some(&second_tree),
        &mut cat_file,
    )
    .unwrap();
    assert_eq!(outcome, ResetOutcome::Updated);
    assert!(
        !log.exists(),
        "DIRC v4 capture + sparse reset must spawn zero git processes: {:?}",
        fs::read_to_string(&log).unwrap_or_default()
    );
    let after_reset = fs::read(scratch.git_dir().join("index")).unwrap();
    assert_eq!(
        &after_reset[4..8],
        &4u32.to_be_bytes(),
        "sparse reset must preserve DIRC v4"
    );

    // Mark keep/a.txt skip-worktree in process on the DIRC v4 index.
    let mark_outcome = mark_with(&git, &repo, &[b"keep/a.txt".to_vec()], &[], &FAST).unwrap();
    assert_eq!(mark_outcome, MarkOutcome::Applied);
    assert!(
        !log.exists(),
        "DIRC v4 mark_with must spawn zero git processes: {:?}",
        fs::read_to_string(&log).unwrap_or_default()
    );
    let after_mark = fs::read(scratch.git_dir().join("index")).unwrap();
    assert_eq!(
        &after_mark[4..8],
        &4u32.to_be_bytes(),
        "in-process mark must preserve DIRC v4"
    );

    drop(guard);
    assert_eq!(status_tracked(&scratch), "");
    let verbose = ls_files_v(&scratch);
    assert!(verbose.contains("S keep/a.txt"), "{verbose}");
    assert!(verbose.contains("S sparse_keep/s.txt"), "{verbose}");
    assert!(!verbose.contains("sparse_drop/d.txt"), "{verbose}");
}

#[test]
fn dirc_v4_refresh_zeroed_entries_updates_in_place() {
    let Some(scratch) = init_scratch("dirc-v4-refresh-in-place") else {
        return;
    };
    git_ok(&scratch, &["config", "--local", "index.version", "4"]);
    commit_path_bytes(&scratch, "dir/a.txt", b"v1\n");
    let first = head_id(&scratch);
    commit_path_bytes(&scratch, "dir/b.txt", b"v2\n");
    let second = head_id(&scratch);

    // Rewind index to `first`, then reset to `second` without `--refresh` so
    // `dir/b.txt` has zeroed stat fields in a DIRC v4 index.
    git_ok(
        &scratch,
        &["read-tree", "--reset", &hex::encode(first.bytes())],
    );
    git_ok(&scratch, &["update-index", "-q", "--refresh"]);
    git_ok(
        &scratch,
        &["read-tree", "--reset", &hex::encode(second.bytes())],
    );

    let mut buf = fs::read(scratch.git_dir().join("index")).unwrap();
    assert_eq!(&buf[4..8], &4u32.to_be_bytes());
    let before = dirc::parse_dirc(ObjectFormat::Sha1, &buf).expect("parse v4 before refresh");
    let b_before = before
        .entries
        .iter()
        .find(|e| e.path.as_ref() == b"dir/b.txt")
        .expect("dir/b.txt present");
    assert_eq!(b_before.stat, dirc::StatFields::default());

    let Some(git) = find_git(&scratch) else {
        return;
    };
    let outcome = refresh_zeroed_entries(
        &git,
        &test_config(false),
        &mut buf,
        SystemTime::now() + Duration::from_secs(5),
    );
    assert_eq!(outcome, TargetedRefresh::Updated);
    assert_eq!(&buf[4..8], &4u32.to_be_bytes());

    let after = dirc::parse_dirc(ObjectFormat::Sha1, &buf).expect("parse v4 after refresh");
    let b_after = after
        .entries
        .iter()
        .find(|e| e.path.as_ref() == b"dir/b.txt")
        .expect("dir/b.txt present");
    assert_ne!(b_after.stat, dirc::StatFields::default());

    fs::write(scratch.git_dir().join("index"), &buf).unwrap();
    assert_eq!(status_tracked(&scratch), "");
}

#[test]
fn dirc_v4_rejects_corrupt_varints_and_malformed_paths() {
    let fmt = ObjectFormat::Sha1;

    // 1. Truncated varint at body_end (continuation bit 0x80 with no following byte).
    let truncated_varint = build_raw_v4(fmt, &[(5, None, vec![0x80], vec![])]);
    assert!(dirc::parse_dirc(fmt, &truncated_varint).is_none());

    // 2. Overflowing varint (10 continuation bytes -> exceeds u64::MAX).
    let overflow_varint = build_raw_v4(fmt, &[(5, None, vec![0xFF; 10], b"a.txt\0".to_vec())]);
    assert!(dirc::parse_dirc(fmt, &overflow_varint).is_none());

    // 3. Non-zero strip_len on entry 0 (exceeds empty previous path).
    let nonzero_first = build_raw_v4(fmt, &[(5, None, encode_varint(1), b"a.txt\0".to_vec())]);
    assert!(dirc::parse_dirc(fmt, &nonzero_first).is_none());

    // 4. strip_len > prev_path.len() on entry 1.
    let strip_too_large = build_raw_v4(
        fmt,
        &[
            (5, None, encode_varint(0), b"a.txt\0".to_vec()),
            (5, None, encode_varint(6), b"b.txt\0".to_vec()),
        ],
    );
    assert!(dirc::parse_dirc(fmt, &strip_too_large).is_none());

    // 5. Missing NUL terminator before body_end.
    let missing_nul = build_raw_v4(fmt, &[(5, None, encode_varint(0), b"a.txt".to_vec())]);
    assert!(dirc::parse_dirc(fmt, &missing_nul).is_none());

    // 6. Empty reconstructed path (strip entire previous path + empty suffix).
    let empty_reconstructed = build_raw_v4(
        fmt,
        &[
            (5, None, encode_varint(0), b"a.txt\0".to_vec()),
            (0, None, encode_varint(5), b"\0".to_vec()),
        ],
    );
    assert!(dirc::parse_dirc(fmt, &empty_reconstructed).is_none());

    // 7. Leading-slash reconstructed path.
    let leading_slash = build_raw_v4(fmt, &[(6, None, encode_varint(0), b"/a.txt\0".to_vec())]);
    assert!(dirc::parse_dirc(fmt, &leading_slash).is_none());

    // 8. Mismatch against 12-bit flags & 0x0FFF full-path length field.
    let short_len_mismatch = build_raw_v4(fmt, &[(4, None, encode_varint(0), b"a.txt\0".to_vec())]);
    assert!(dirc::parse_dirc(fmt, &short_len_mismatch).is_none());

    let max_flag_short_path = build_raw_v4(
        fmt,
        &[(0x0FFF, None, encode_varint(0), b"a.txt\0".to_vec())],
    );
    assert!(dirc::parse_dirc(fmt, &max_flag_short_path).is_none());
}
