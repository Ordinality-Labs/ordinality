//! Unit tests for DIRC v3 read/write, sparse-checkout reset pruning,
//! in-process `mark_with_session`, fallback paths, and `BridgeContext`
//! `sparse_paths` caching.

use std::fs;

use pqvcs_cli_git::bridge_context::{BridgeContext, BridgeContextGitExt};
use pqvcs_cli_git::git::index::dirc;
use pqvcs_cli_git::git::index::{
    capture_staged_once_in_session, reset_to_head_in_session, IndexSession,
};
use pqvcs_cli_git::git::objects::CatFile;
use pqvcs_kernel::git::{git_index_checksum, ObjectFormat};

use super::{
    bridge_marked, find_git, git_ok, head_id, head_tree, init_scratch, isolate_git_env,
    logging_git, mark_with, output_text, run_git, sparse_paths, test_config, CaptureOutcome,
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

/// Builds a synthetic DIRC index with an appended extension (such as `sdir`)
/// and a valid trailing checksum.
fn append_dirc_extension(
    format: ObjectFormat,
    index_bytes: &[u8],
    sig: &[u8; 4],
    payload: &[u8],
) -> Vec<u8> {
    let oid_len = format.digest_len();
    let body_end = index_bytes.len() - oid_len;
    let mut out = index_bytes[..body_end].to_vec();
    out.extend_from_slice(sig);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    let checksum = git_index_checksum(format, &out);
    out.extend_from_slice(&checksum);
    out
}

#[test]
fn dirc_v3_serialization_roundtrip_alignment_and_git_acceptance_sha1_and_sha256() {
    for (format, name) in [
        (ObjectFormat::Sha1, "dirc-v3-sha1"),
        (ObjectFormat::Sha256, "dirc-v3-sha256"),
    ] {
        let Some(scratch) = init_scratch_format(name, format) else {
            continue;
        };
        // Create 8 paths of consecutive lengths (1..=8) so every `raw_len % 8`
        // alignment residue is exercised with the 2-byte DIRC v3 extended word.
        let mut names = Vec::new();
        for len in 1..=8 {
            let path = format!("{}.t", "a".repeat(len));
            commit_path_bytes(&scratch, &path, format!("content-{len}\n").as_bytes());
            names.push(path);
        }
        let raw = fs::read(scratch.git_dir().join("index")).unwrap();
        let parsed = dirc::parse_dirc(format, &raw).expect("parse baseline index");

        // All non-sparse -> DIRC v2.
        let v2_entries: Vec<dirc::DircEntry> = parsed
            .entries
            .iter()
            .map(|e| dirc::DircEntry {
                stat: e.stat,
                mode: e.mode,
                oid: e.oid.to_vec(),
                skip_worktree: false,
                path: e.path.to_vec(),
            })
            .collect();
        let v2_bytes = dirc::serialize_dirc(format, &v2_entries).expect("serialize v2");
        assert_eq!(&v2_bytes[4..8], &2u32.to_be_bytes());

        // Alternate entries marked skip_worktree -> DIRC v3.
        let v3_entries: Vec<dirc::DircEntry> = parsed
            .entries
            .iter()
            .enumerate()
            .map(|(i, e)| dirc::DircEntry {
                stat: e.stat,
                mode: e.mode,
                oid: e.oid.to_vec(),
                skip_worktree: i % 2 == 0,
                path: e.path.to_vec(),
            })
            .collect();
        let v3_bytes = dirc::serialize_dirc(format, &v3_entries).expect("serialize v3");
        assert_eq!(&v3_bytes[4..8], &3u32.to_be_bytes());

        // Round-trip through our own parser and through real Git (`git status` + `git ls-files -v`).
        let reparsed = dirc::parse_dirc(format, &v3_bytes).expect("reparse DIRC v3");
        assert_eq!(reparsed.entries.len(), v3_entries.len());

        fs::write(scratch.git_dir().join("index"), &v3_bytes).unwrap();
        assert_eq!(
            status_tracked(&scratch),
            "",
            "git status must accept our serialized DIRC v3 index ({format:?})"
        );
        let verbose = ls_files_v(&scratch);
        for (i, entry) in v3_entries.iter().enumerate() {
            let path_str = std::str::from_utf8(&entry.path).unwrap();
            let expected_prefix = if i % 2 == 0 { "S " } else { "H " };
            assert!(
                verbose.contains(&format!("{expected_prefix}{path_str}")),
                "expected {expected_prefix}{path_str} in git ls-files -v ({format:?}):\n{verbose}"
            );
        }

        // Verify `sparse_paths` reads the DIRC v3 index in process with zero git spawns.
        let log = scratch.root.join("git-sparse-read.log");
        let Some((_bin_dir, shim)) = logging_git(&log) else {
            continue;
        };
        let mut guard = EnvGuard::new();
        isolate_git_env(&mut guard, &scratch.home);
        guard.set("ORD_GIT", &shim);
        let Some(git) = find_git(&scratch) else {
            continue;
        };
        let _ = fs::remove_file(&log);
        let cfg = config_for_format(format, true);
        let got = sparse_paths(&git, &cfg).unwrap();
        let expected_sparse: Vec<Vec<u8>> = v3_entries
            .iter()
            .filter(|e| e.skip_worktree)
            .map(|e| e.path.clone())
            .collect();
        assert_eq!(got, expected_sparse);
        assert!(
            !log.exists(),
            "sparse_paths must not spawn git on DIRC v3 ({format:?}): {:?}",
            fs::read_to_string(&log).unwrap_or_default()
        );
    }
}

#[test]
fn parse_dirc_rejects_sdir_extension_and_directory_mode_and_sparse_paths_falls_back() {
    let Some(scratch) = init_scratch("dirc-reject-sdir-and-dirmode") else {
        return;
    };
    commit_path_bytes(&scratch, "a.txt", b"a\n");
    commit_path_bytes(&scratch, "b.txt", b"b\n");
    git_ok(&scratch, &["update-index", "--skip-worktree", "b.txt"]);
    let raw = fs::read(scratch.git_dir().join("index")).unwrap();
    assert!(dirc::parse_dirc(ObjectFormat::Sha1, &raw).is_some());

    // 1. Append an `sdir` extension -> parser must return None.
    let with_sdir = append_dirc_extension(ObjectFormat::Sha1, &raw, b"sdir", b"");
    assert!(
        dirc::parse_dirc(ObjectFormat::Sha1, &with_sdir).is_none(),
        "sdir extension must be rejected"
    );

    // 2. Patch entry mode to 0o040000 (sparse directory entry) and recompute checksum -> None.
    let mut with_dir_mode = raw.clone();
    // First entry starts at offset 12; mode is at entry_start + 24 = offset 36.
    with_dir_mode[36..40].copy_from_slice(&0o040000u32.to_be_bytes());
    let body_end = with_dir_mode.len() - 20;
    let checksum = git_index_checksum(ObjectFormat::Sha1, &with_dir_mode[..body_end]);
    with_dir_mode[body_end..].copy_from_slice(&checksum);
    assert!(
        dirc::parse_dirc(ObjectFormat::Sha1, &with_dir_mode).is_none(),
        "directory mode 0o040000 must be rejected"
    );

    // 3. DIRC v4 index -> sparse_paths falls back to `git ls-files -z -t`.
    git_ok(&scratch, &["update-index", "--index-version", "4"]);
    let log = scratch.root.join("git-v4-fallback.log");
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
    let got = sparse_paths(&git, &test_config(true)).unwrap();
    assert_eq!(got, vec![b"b.txt".to_vec()]);
    let invocations = fs::read_to_string(&log).unwrap_or_default();
    assert!(
        invocations.contains("ls-files"),
        "DIRC v4 must fall back to git ls-files, got:\n{invocations}"
    );

    // 4. Split-index ("link") -> sparse_paths falls back to `git ls-files -z -t`.
    drop(guard);
    git_ok(&scratch, &["update-index", "--index-version", "3"]);
    git_ok(&scratch, &["update-index", "--split-index"]);
    let _ = fs::remove_file(&log);
    let mut guard = EnvGuard::new();
    isolate_git_env(&mut guard, &scratch.home);
    guard.set("ORD_GIT", &shim);
    let Some(git) = find_git(&scratch) else {
        return;
    };
    let _ = fs::remove_file(&log);
    let got = sparse_paths(&git, &test_config(true)).unwrap();
    assert_eq!(got, vec![b"b.txt".to_vec()]);
    let invocations = fs::read_to_string(&log).unwrap_or_default();
    assert!(
        invocations.contains("ls-files"),
        "split-index must fall back to git ls-files, got:\n{invocations}"
    );
}

#[test]
fn sparse_reset_runs_in_process_with_zero_git_spawns_and_prunes_removed_paths() {
    let Some(scratch) = init_scratch("sparse-reset-in-process") else {
        return;
    };
    commit_path_bytes(&scratch, "keep/a.txt", b"a1\n");
    commit_path_bytes(&scratch, "sparse_keep/s.txt", b"s1\n");
    commit_path_bytes(&scratch, "sparse_drop/d.txt", b"d1\n");
    let first_head = head_id(&scratch);
    let first_tree = head_tree(&scratch);

    // Second commit modifies keep/a.txt and removes sparse_drop/d.txt while
    // leaving sparse_keep/ untouched (exercising subtree pruning with sparse entries).
    fs::write(scratch.work.join("keep/a.txt"), b"a2\n").unwrap();
    git_ok(&scratch, &["rm", "-q", "sparse_drop/d.txt"]);
    git_ok(&scratch, &["add", "keep/a.txt"]);
    git_ok(&scratch, &["commit", "--quiet", "-m", "second"]);
    let second_head = head_id(&scratch);
    let second_tree = head_tree(&scratch);

    // Rewind index to first_head and mark both sparse paths skip-worktree.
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

    let log = scratch.root.join("git-sparse-reset.log");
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

    let cfg = test_config(true);
    let mut session = IndexSession::new();
    let mut cat_file: Option<CatFile> = None;

    #[cfg(debug_assertions)]
    {
        let _ = dirc::take_dirc_parse_count();
        let _ = dirc::take_dirc_serialize_count();
    }

    let captured = match capture_staged_once_in_session(
        &mut session,
        &git,
        Some(&first_tree),
        Some(&second_tree),
    )
    .unwrap()
    {
        CaptureOutcome::Clean(c) => c,
        other => panic!("expected clean capture, got {other:?}"),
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

    #[cfg(debug_assertions)]
    {
        assert_eq!(
            dirc::take_dirc_parse_count(),
            1,
            "capture + sparse reset must parse .git/index at most once"
        );
        assert_eq!(
            dirc::take_dirc_serialize_count(),
            1,
            "sparse reset must serialize replacement DIRC v3 buffer once"
        );
    }

    let invocations = fs::read_to_string(&log).unwrap_or_default();
    assert!(
        !invocations.contains("read-tree")
            && !invocations.contains("ls-files")
            && !invocations.contains("update-index"),
        "sparse reset must not spawn read-tree, ls-files, or update-index:\n{invocations}"
    );

    drop(guard);
    assert_eq!(status_tracked(&scratch), "");
    let verbose = ls_files_v(&scratch);
    assert!(verbose.contains("H keep/a.txt"), "{verbose}");
    assert!(verbose.contains("S sparse_keep/s.txt"), "{verbose}");
    assert!(!verbose.contains("sparse_drop/d.txt"), "{verbose}");
}

#[test]
fn mark_with_session_runs_in_process_zero_spawns_and_falls_back_on_unsupported() {
    let Some(scratch) = init_scratch("mark-in-process") else {
        return;
    };
    commit_path_bytes(&scratch, "a.txt", b"a\n");
    commit_path_bytes(&scratch, "b.txt", b"b\n");
    commit_path_bytes(&scratch, "c.txt", b"c\n");
    let repo = Repo::init(&scratch.work, HashAlgorithm::Sha384, Profile::Default).unwrap();

    let log = scratch.root.join("git-mark-in-process.log");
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

    // 1. Mark a.txt and b.txt in process (zero git spawns).
    let outcome = mark_with(
        &git,
        &repo,
        &[b"a.txt".to_vec(), b"b.txt".to_vec()],
        &[],
        &FAST,
    )
    .unwrap();
    assert_eq!(outcome, MarkOutcome::Applied);
    assert!(
        !log.exists(),
        "in-process mark must spawn zero git processes: {:?}",
        fs::read_to_string(&log).unwrap_or_default()
    );

    // 2. Simultaneously mark c.txt + b.txt (mark wins over unmark for b.txt) and unmark a.txt.
    let outcome = mark_with(
        &git,
        &repo,
        &[b"b.txt".to_vec(), b"c.txt".to_vec()],
        &[b"a.txt".to_vec(), b"b.txt".to_vec()],
        &FAST,
    )
    .unwrap();
    assert_eq!(outcome, MarkOutcome::Applied);
    assert!(
        !log.exists(),
        "in-process combined mark+unmark must spawn zero git processes: {:?}",
        fs::read_to_string(&log).unwrap_or_default()
    );

    drop(guard);
    assert_eq!(status_tracked(&scratch), "");
    let verbose = ls_files_v(&scratch);
    assert!(verbose.contains("H a.txt"), "{verbose}");
    assert!(verbose.contains("S b.txt"), "{verbose}");
    assert!(verbose.contains("S c.txt"), "{verbose}");
    assert_eq!(
        bridge_marked(&repo).unwrap(),
        [b"b.txt".to_vec(), b"c.txt".to_vec()].into_iter().collect()
    );

    // 3. assume_valid entry forces fallback to Git so the assume_valid flag is preserved.
    git_ok(&scratch, &["update-index", "--assume-unchanged", "a.txt"]);
    let _ = fs::remove_file(&log);
    let mut guard = EnvGuard::new();
    isolate_git_env(&mut guard, &scratch.home);
    guard.set("ORD_GIT", &shim);
    let Some(git) = find_git(&scratch) else {
        return;
    };
    let _ = fs::remove_file(&log);
    let outcome = mark_with(&git, &repo, &[], &[b"c.txt".to_vec()], &FAST).unwrap();
    assert_eq!(outcome, MarkOutcome::Applied);
    let invocations = fs::read_to_string(&log).unwrap_or_default();
    assert!(
        invocations.contains("update-index"),
        "assume_valid index must fall back to git update-index:\n{invocations}"
    );
    drop(guard);
    let verbose = ls_files_v(&scratch);
    assert!(
        verbose.contains("h a.txt"),
        "assume_valid flag on a.txt must be preserved via fallback:\n{verbose}"
    );
    assert!(verbose.contains("H c.txt"), "{verbose}");
}

#[test]
fn bridge_context_caches_sparse_paths_and_clears_on_invalidate_after_export() {
    let mut ctx = BridgeContext::default();
    assert_eq!(ctx.sparse_paths(), None);

    ctx.set_sparse_paths(vec![b"dir/a.txt".to_vec(), b"dir/b.txt".to_vec()]);
    assert_eq!(
        ctx.sparse_paths(),
        Some([b"dir/a.txt".to_vec(), b"dir/b.txt".to_vec()].as_slice())
    );

    ctx.invalidate_after_export();
    assert_eq!(
        ctx.sparse_paths(),
        None,
        "invalidate_after_export must clear cached sparse_paths"
    );
}
