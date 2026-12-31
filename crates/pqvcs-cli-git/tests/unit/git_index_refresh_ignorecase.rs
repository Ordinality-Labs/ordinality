use std::fs;
use std::time::{Duration, SystemTime};

use pqvcs_kernel::git::ObjectFormat;

use pqvcs_cli_git::git::attributes::take_disk_attribute_reads;
use pqvcs_cli_git::git::index::dirc::{self, StatFields};
use pqvcs_cli_git::git::index::refresh::{refresh_zeroed_entries, TargetedRefresh};

use crate::git_index_refresh_safety::{
    commit_bytes, git_ok, head_hex, init_scratch, make_cfg, prepare_zeroed_index,
};

#[test]
fn ignorecase_worktree_gitattributes_refresh_preserves_symlink_and_exact_stat_guards() {
    let Some((scratch, git)) = init_scratch("ignorecase-worktree-attrs") else {
        return;
    };
    git_ok(&scratch, &["config", "--local", "core.ignorecase", "true"]);
    commit_bytes(&scratch, "base.txt", b"base\n");
    let first = head_hex(&scratch);

    commit_bytes(&scratch, "Sub/.gitattributes", b"*.txt text\n");
    commit_bytes(&scratch, "Sub/crlf.txt", b"hello\r\n");
    let second = head_hex(&scratch);

    let mut cfg = make_cfg();
    cfg.ignorecase = true;

    // 1. Subdirectory `.gitattributes` applies under `core.ignorecase = true`
    //    and refreshes the CRLF working-tree file cleanly in process.
    let mut buf = prepare_zeroed_index(&scratch, &first, &second);
    let _ = take_disk_attribute_reads();
    let outcome = refresh_zeroed_entries(
        &git,
        &cfg,
        &mut buf,
        SystemTime::now() + Duration::from_secs(5),
    );
    assert_eq!(outcome, TargetedRefresh::Updated);
    let reads = take_disk_attribute_reads();
    assert!(
        reads >= 2,
        "expected root + Sub/.gitattributes reads, got {reads}"
    );
    fs::write(scratch.git_dir().join("index"), &buf).unwrap();
    let status = String::from_utf8(
        git_ok(&scratch, &["status", "--porcelain", "--untracked-files=no"]).stdout,
    )
    .unwrap();
    assert!(status.is_empty(), "expected clean status, got: {status}");

    // 2. Exact-case regular-file stat verification stays intact when on-disk
    //    directory casing differs from the index path.
    fs::remove_dir_all(scratch.work.join("Sub")).unwrap();
    fs::create_dir_all(scratch.work.join("sub")).unwrap();
    fs::write(scratch.work.join("sub/.gitattributes"), b"*.txt text\n").unwrap();
    fs::write(scratch.work.join("sub/crlf.txt"), b"hello\r\n").unwrap();

    let mut buf = prepare_zeroed_index(&scratch, &first, &second);
    let outcome = refresh_zeroed_entries(
        &git,
        &cfg,
        &mut buf,
        SystemTime::now() + Duration::from_secs(5),
    );
    // On case-sensitive FS, tracked `Sub/.gitattributes` is missing -> FallbackToGit.
    // On case-insensitive FS, attribute probe succeeds via `WorktreeResolver(_, false)`
    // while exact-case stat check leaves `Sub/crlf.txt` zeroed -> Unchanged.
    assert!(
        matches!(
            outcome,
            TargetedRefresh::Unchanged | TargetedRefresh::FallbackToGit
        ),
        "case-mismatched regular file must never be stamped: {outcome:?}"
    );
    let parsed = dirc::parse_dirc(ObjectFormat::Sha1, &buf).unwrap();
    let entry = parsed
        .entries
        .iter()
        .find(|e| e.path.as_ref() == b"Sub/crlf.txt")
        .unwrap();
    assert_eq!(entry.stat, StatFields::default());

    // 3. Symlink ancestor containment stays enforced for attribute probes under ignorecase.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let outside = scratch.root.join("outside-ignorecase");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join(".gitattributes"), b"*.txt text\n").unwrap();
        fs::write(outside.join("crlf.txt"), b"hello\r\n").unwrap();

        fs::remove_dir_all(scratch.work.join("sub")).unwrap();
        symlink(&outside, scratch.work.join("Sub")).unwrap();

        let mut buf = prepare_zeroed_index(&scratch, &first, &second);
        let outcome = refresh_zeroed_entries(
            &git,
            &cfg,
            &mut buf,
            SystemTime::now() + Duration::from_secs(5),
        );
        assert_eq!(
            outcome,
            TargetedRefresh::FallbackToGit,
            "tracked .gitattributes behind symlink ancestor must still fall back under ignorecase"
        );
    }
}
