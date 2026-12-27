//! Single-pass DIRC capture/reset, format-2 `last-index-state` cache, and
//! in-memory refresh fallback tests.

use std::fs;

#[cfg(unix)]
use pqvcs_cli_git::git::binary::test_support::{isolate_git_env, EnvGuard};
#[cfg(debug_assertions)]
use pqvcs_cli_git::git::index::dirc;
#[cfg(debug_assertions)]
use pqvcs_cli_git::git::index::{
    capture_staged_once_in_session, reset_to_head_in_session, IndexSession,
};
#[cfg(debug_assertions)]
use pqvcs_cli_git::git::objects::CatFile;

#[cfg(unix)]
use super::logging_git;
#[cfg(debug_assertions)]
use super::CaptureOutcome;
use super::{
    cached_index_tree, find_git, git_ok, head_id, head_tree, init_scratch, output_text, reset_with,
    snapshot_index, test_config, ResetOutcome, ResetPlan, ResetTarget, Scratch,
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

#[cfg(debug_assertions)]
fn status_tracked(scratch: &Scratch) -> String {
    output_text(&git_ok(
        scratch,
        &["status", "--porcelain", "--untracked-files=no"],
    ))
}

#[cfg(debug_assertions)]
#[test]
fn single_pass_capture_and_reset_parses_and_serializes_once_with_refreshed_zeroed_entries() {
    let Some(scratch) = init_scratch("dirc-single-pass") else {
        return;
    };
    let Some(git) = find_git(&scratch) else {
        return;
    };

    commit_path_bytes(&scratch, "a.txt", b"v1\n");
    commit_path_bytes(&scratch, "sub/keep.txt", b"keep\n");
    let first_head = head_id(&scratch);
    let first_tree = head_tree(&scratch);

    commit_path_bytes(&scratch, "a.txt", b"v2\n");
    commit_path_bytes(&scratch, "added/b.txt", b"added\n");
    let second_head = head_id(&scratch);
    let second_tree = head_tree(&scratch);

    // Cold cache: rewind index to first_head, then capture + reset to second_head.
    git_ok(
        &scratch,
        &["read-tree", "--reset", &hex::encode(first_head.bytes())],
    );
    git_ok(&scratch, &["update-index", "-q", "--refresh"]);

    let cfg = test_config(false);
    let mut session = IndexSession::new();
    let mut cat_file: Option<CatFile> = None;

    let _ = dirc::take_dirc_parse_count();
    let _ = dirc::take_dirc_serialize_count();

    let captured = match capture_staged_once_in_session(
        &mut session,
        &git,
        Some(&first_tree),
        Some(&second_tree),
    )
    .unwrap()
    {
        CaptureOutcome::Clean(captured) => captured,
        other => panic!("expected clean capture, got {other:?}"),
    };
    assert_eq!(captured.staged, first_tree);

    let reset = reset_to_head_in_session(
        &mut session,
        &git,
        &cfg,
        &ResetTarget::Commit(second_head.clone()),
        &captured.snapshot,
        Some(&second_tree),
        &mut cat_file,
    )
    .unwrap();
    assert_eq!(reset, ResetOutcome::Updated);

    assert_eq!(
        dirc::take_dirc_parse_count(),
        1,
        "cold capture + reset must parse .git/index at most once"
    );
    assert_eq!(
        dirc::take_dirc_serialize_count(),
        1,
        "in-process reset must serialize replacement DIRC buffer once after stat refresh"
    );
    assert_eq!(
        status_tracked(&scratch),
        "",
        "zeroed entries must be refreshed in memory before serializing"
    );

    let state_text = fs::read_to_string(scratch.work.join(".ord/git/last-index-state")).unwrap();
    assert!(
        state_text.starts_with("format = 2\n"),
        "expected format = 2 last-index-state, got:\n{state_text}"
    );

    // Warm cache: create a third commit while keeping the format-2 last-index-state
    // matching the index just written for second_tree.
    commit_path_bytes(&scratch, "a.txt", b"v3\n");
    let third_head = head_id(&scratch);
    let third_tree = head_tree(&scratch);

    // Reset back to second_head via reset_with so last-index-state is fresh for second_tree.
    let snap_before_warm = snapshot_index(&scratch.git_dir()).unwrap();
    assert_eq!(
        reset_with(
            &git,
            &cfg,
            &ResetTarget::Commit(second_head),
            &snap_before_warm,
            ResetPlan::Fresh,
            Some(&second_tree),
        )
        .unwrap(),
        ResetOutcome::Updated
    );

    let mut session2 = IndexSession::new();
    let mut cat_file2: Option<CatFile> = None;
    let _ = dirc::take_dirc_parse_count();
    let _ = dirc::take_dirc_serialize_count();

    let captured2 = match capture_staged_once_in_session(
        &mut session2,
        &git,
        Some(&second_tree),
        Some(&third_tree),
    )
    .unwrap()
    {
        CaptureOutcome::Clean(captured) => captured,
        other => panic!("expected clean warm capture, got {other:?}"),
    };
    let reset2 = reset_to_head_in_session(
        &mut session2,
        &git,
        &cfg,
        &ResetTarget::Commit(third_head),
        &captured2.snapshot,
        Some(&third_tree),
        &mut cat_file2,
    )
    .unwrap();
    assert_eq!(reset2, ResetOutcome::Updated);

    assert_eq!(
        dirc::take_dirc_parse_count(),
        1,
        "warm capture + reset must parse .git/index at most once"
    );
    assert_eq!(
        dirc::take_dirc_serialize_count(),
        1,
        "warm reset must serialize replacement DIRC buffer once"
    );
    assert_eq!(status_tracked(&scratch), "");
}

#[test]
fn format_2_last_index_state_cache_hit_legacy_v1_miss_and_midfile_corruption_rejection() {
    let Some(scratch) = init_scratch("dirc-state-v2") else {
        return;
    };
    let Some(git) = find_git(&scratch) else {
        return;
    };

    commit_path_bytes(&scratch, "a.txt", b"hello\n");
    let head = head_id(&scratch);
    let tree = head_tree(&scratch);
    let cfg = test_config(false);

    let expected = snapshot_index(&scratch.git_dir()).unwrap();
    assert_eq!(
        reset_with(
            &git,
            &cfg,
            &ResetTarget::Commit(head.clone()),
            &expected,
            ResetPlan::Fresh,
            Some(&tree),
        )
        .unwrap(),
        ResetOutcome::Updated
    );

    // 1. Format-2 cache hit on valid index.
    let state_path = scratch.work.join(".ord/git/last-index-state");
    let state_text = fs::read_to_string(&state_path).unwrap();
    assert!(state_text.starts_with("format = 2\n"), "{state_text}");
    let snap = snapshot_index(&scratch.git_dir()).unwrap();
    assert_eq!(
        cached_index_tree(&git, &snap, Some(&tree)),
        Some(tree.clone())
    );

    // 2. Legacy format = 1 file is treated as a cache miss and rebuilt on next reset.
    let legacy_v1 = state_text.replacen("format = 2\n", "format = 1\n", 1);
    fs::write(&state_path, legacy_v1).unwrap();
    assert_eq!(
        cached_index_tree(&git, &snap, Some(&tree)),
        None,
        "legacy format = 1 last-index-state must miss"
    );
    assert_eq!(
        reset_with(
            &git,
            &cfg,
            &ResetTarget::Commit(head),
            &snap,
            ResetPlan::Fresh,
            Some(&tree),
        )
        .unwrap(),
        ResetOutcome::Updated
    );
    let rebuilt_text = fs::read_to_string(&state_path).unwrap();
    assert!(
        rebuilt_text.starts_with("format = 2\n"),
        "reset must rebuild cache as format = 2: {rebuilt_text}"
    );

    // 3. Mid-file corruption with unchanged length and trailing checksum must be rejected.
    let index_path = scratch.git_dir().join("index");
    let original_bytes = fs::read(&index_path).unwrap();
    let mut corrupted = original_bytes.clone();
    // Flip a byte inside the first entry's stat/oid region (keeping header & trailer intact).
    let mid = 16;
    corrupted[mid] ^= 0xFF;
    fs::write(&index_path, &corrupted).unwrap();
    let corrupt_snap = snapshot_index(&scratch.git_dir()).unwrap();
    assert_eq!(
        cached_index_tree(&git, &corrupt_snap, Some(&tree)),
        None,
        "mid-file index corruption must fail DIRC checksum verification in cached_index_tree"
    );

    // Restore valid index for cleanup sanity.
    fs::write(&index_path, &original_bytes).unwrap();
}

#[cfg(unix)]
#[test]
fn reset_falls_back_to_git_when_delegated_filter_fails_during_in_memory_refresh() {
    let Some(scratch) = init_scratch("dirc-broken-filter-fallback") else {
        return;
    };
    commit_path_bytes(&scratch, "a.txt", b"one\n");
    let first_head = head_id(&scratch);
    commit_path_bytes(&scratch, "a.txt", b"two\n");
    let second_head = head_id(&scratch);
    let second_tree = head_tree(&scratch);

    git_ok(
        &scratch,
        &["read-tree", "--reset", &hex::encode(first_head.bytes())],
    );
    git_ok(&scratch, &["config", "filter.broken.clean", "exit 1"]);
    git_ok(&scratch, &["config", "filter.broken.required", "true"]);
    fs::write(
        scratch.work.join(".gitattributes"),
        b"*.txt filter=broken\n",
    )
    .unwrap();

    let log = scratch.root.join("filter-fallback.log");
    let Some((_bin_dir, shim)) = logging_git(&log) else {
        return;
    };
    let mut env = EnvGuard::new();
    isolate_git_env(&mut env, &scratch.home);
    env.set("ORD_GIT", &shim);
    let Some(git) = find_git(&scratch) else {
        return;
    };
    let _ = fs::remove_file(&log);

    let expected = snapshot_index(&scratch.git_dir()).unwrap();
    let outcome = reset_with(
        &git,
        &test_config(false),
        &ResetTarget::Commit(second_head),
        &expected,
        ResetPlan::Fresh,
        Some(&second_tree),
    );
    assert!(
        outcome.is_err(),
        "failing required filter must fall back to git update-index and surface its error: {outcome:?}"
    );

    let spawns = fs::read_to_string(&log).unwrap_or_default();
    assert!(
        spawns.contains("read-tree") && spawns.contains("update-index"),
        "failing delegated filter during in-memory refresh must fall back to git read-tree and update-index: {spawns}"
    );
}
