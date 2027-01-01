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

#[cfg(windows)]
#[test]
fn windows_ignorecase_false_rejects_case_folded_short_name_ads_and_device_aliases() {
    use pqvcs_cli_git::git::index::dirc::DircEntry;
    use pqvcs_cli_git::git::index::refresh::refresh_dirc_entries;

    let Some((scratch, git)) = init_scratch("windows-ignorecase-false-aliases") else {
        return;
    };
    git_ok(&scratch, &["config", "--local", "core.ignorecase", "false"]);
    git_ok(&scratch, &["config", "filter.broken.clean", "exit 1"]);
    git_ok(&scratch, &["config", "filter.broken.required", "true"]);

    commit_bytes(&scratch, "base.txt", b"base\n");
    let first = head_hex(&scratch);
    commit_bytes(&scratch, "Sub/Item.txt", b"hello\n");
    let second = head_hex(&scratch);

    let cfg = make_cfg();
    assert!(!cfg.ignorecase);

    // Grab the committed blob OID for `hello\n`.
    let base_buf = prepare_zeroed_index(&scratch, &first, &second);
    let parsed = dirc::parse_dirc(ObjectFormat::Sha1, &base_buf).unwrap();
    let item_oid = parsed
        .entries
        .iter()
        .find(|e| e.path.as_ref() == b"Sub/Item.txt")
        .unwrap()
        .oid
        .to_vec();

    // 1. Case-folded leaf must not be stamped when core.ignorecase = false.
    fs::remove_file(scratch.work.join("Sub/Item.txt")).unwrap();
    fs::write(scratch.work.join("Sub/item.txt"), b"hello\n").unwrap();
    let mut buf = prepare_zeroed_index(&scratch, &first, &second);
    let outcome = refresh_zeroed_entries(
        &git,
        &cfg,
        &mut buf,
        SystemTime::now() + Duration::from_secs(5),
    );
    assert_eq!(
        outcome,
        TargetedRefresh::Unchanged,
        "case-folded leaf must be rejected on Windows even with core.ignorecase = false"
    );
    let parsed = dirc::parse_dirc(ObjectFormat::Sha1, &buf).unwrap();
    let entry = parsed
        .entries
        .iter()
        .find(|e| e.path.as_ref() == b"Sub/Item.txt")
        .unwrap();
    assert_eq!(entry.stat, StatFields::default());

    // 2. Case-folded ancestor directory must neither stamp files nor load
    //    untracked `.gitattributes` (filter=broken would fail or fall back if loaded).
    fs::remove_dir_all(scratch.work.join("Sub")).unwrap();
    fs::create_dir_all(scratch.work.join("sub")).unwrap();
    fs::write(
        scratch.work.join("sub/.gitattributes"),
        b"*.txt filter=broken\n",
    )
    .unwrap();
    fs::write(scratch.work.join("sub/Item.txt"), b"hello\n").unwrap();

    let mut buf = prepare_zeroed_index(&scratch, &first, &second);
    let outcome = refresh_zeroed_entries(
        &git,
        &cfg,
        &mut buf,
        SystemTime::now() + Duration::from_secs(5),
    );
    assert_eq!(
        outcome,
        TargetedRefresh::Unchanged,
        "case-folded ancestor must not load untracked .gitattributes or stamp file"
    );

    // Restore exact-cased `Sub/Item.txt` for ADS, reserved-device, and 8.3 checks.
    fs::remove_dir_all(scratch.work.join("sub")).unwrap();
    fs::create_dir_all(scratch.work.join("Sub")).unwrap();
    fs::write(scratch.work.join("Sub/Item.txt"), b"hello\n").unwrap();
    fs::write(scratch.work.join("Sub/1234567890"), b"hello\n").unwrap();

    // 3. NTFS Alternate Data Streams and reserved device names must be rejected
    //    without stamping or falling back on untracked paths.
    for alias in [
        b"Sub/Item.txt:stream".as_slice(),
        b"Sub/Item.txt:$DATA".as_slice(),
        b"Sub:ads/Item.txt".as_slice(),
        b".git:$DATA".as_slice(),
        b"CON".as_slice(),
        b"Sub/NUL.txt".as_slice(),
    ] {
        let mut entries = vec![DircEntry {
            stat: StatFields::default(),
            mode: 0o100644,
            oid: item_oid.clone(),
            skip_worktree: false,
            path: alias.to_vec(),
        }];
        let outcome = refresh_dirc_entries(
            &git,
            &cfg,
            &mut entries,
            SystemTime::now() + Duration::from_secs(5),
            None,
        );
        assert_eq!(
            outcome,
            TargetedRefresh::Unchanged,
            "Windows guard must reject {:?} with core.ignorecase = false",
            String::from_utf8_lossy(alias)
        );
        assert_eq!(entries[0].stat, StatFields::default());
    }

    // 4. 8.3 short-name alias (when NTFS short names are enabled) must be
    //    rejected even with core.ignorecase = false.
    if fs::symlink_metadata(scratch.work.join("Sub/123456~1")).is_ok() {
        let mut short_alias = vec![DircEntry {
            stat: StatFields::default(),
            mode: 0o100644,
            oid: item_oid,
            skip_worktree: false,
            path: b"Sub/123456~1".to_vec(),
        }];
        let outcome = refresh_dirc_entries(
            &git,
            &cfg,
            &mut short_alias,
            SystemTime::now() + Duration::from_secs(5),
            None,
        );
        assert_eq!(
            outcome,
            TargetedRefresh::Unchanged,
            "8.3 short-name alias must be rejected on Windows even with core.ignorecase = false"
        );
        assert_eq!(short_alias[0].stat, StatFields::default());
    }

    // 5. Tracked `Sub/.gitattributes` under a case-folded `sub` ancestor must
    //    trigger FallbackToGit even when core.ignorecase = false.
    commit_bytes(&scratch, "Sub/.gitattributes", b"*.txt text\n");
    commit_bytes(&scratch, "Sub/crlf.txt", b"hello\r\n");
    let third = head_hex(&scratch);

    fs::remove_dir_all(scratch.work.join("Sub")).unwrap();
    fs::create_dir_all(scratch.work.join("sub")).unwrap();
    fs::write(scratch.work.join("sub/.gitattributes"), b"*.txt text\n").unwrap();
    fs::write(scratch.work.join("sub/crlf.txt"), b"hello\r\n").unwrap();

    let mut buf = prepare_zeroed_index(&scratch, &second, &third);
    let outcome = refresh_zeroed_entries(
        &git,
        &cfg,
        &mut buf,
        SystemTime::now() + Duration::from_secs(5),
    );
    assert_eq!(
        outcome,
        TargetedRefresh::FallbackToGit,
        "tracked .gitattributes under case-folded ancestor must fall back with core.ignorecase = false"
    );
}
