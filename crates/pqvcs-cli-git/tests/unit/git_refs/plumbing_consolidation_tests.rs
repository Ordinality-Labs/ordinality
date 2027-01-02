use super::{
    commit_file, find_git, git_ok, git_version_at_least, init_repo, read_head_link, read_state,
    ref_exists, ref_get, test_config, transaction, HeadLink, HeadState, HeadUpdate, ObjectFormat,
    RefError, RefStorage, RefUpdate,
};
#[cfg(unix)]
use super::{
    fs, init_scratch, output_text, read_files_head_link, read_state_fallback, Git, Path, PathBuf,
    Scratch,
};

#[cfg(unix)]
fn logging_git_wrapper(
    scratch: &Scratch,
    real: &Git,
    name: &str,
    spoof_version: Option<&str>,
) -> (
    pqvcs_cli_git::git::binary::test_support::TestDir,
    pqvcs_cli_git::git::binary::test_support::EnvGuard,
    PathBuf,
    Git,
) {
    let real_exe = real.exe().display().to_string();
    let log_path = scratch.root.join(format!("{name}.log"));
    let version_hook = match spoof_version {
        Some(ver) => format!(
            "for arg in \"$@\"; do\n\
               if [ \"$arg\" = \"version\" ]; then\n\
                 echo \"git version {ver}\"\n\
                 exit 0\n\
               fi\n\
             done\n"
        ),
        None => String::new(),
    };
    let unix_script = format!(
        "#!/bin/sh\n\
         echo \"$@\" >> \"{}\"\n\
         {version_hook}\
         exec \"{}\" \"$@\"\n",
        log_path.display(),
        real_exe
    );
    let bin_dir = pqvcs_cli_git::git::binary::test_support::TestDir::new_executable(name);
    let wrapper = pqvcs_cli_git::git::binary::test_support::fake_git(
        bin_dir.path(),
        name,
        &unix_script,
        "@echo off\r\n",
    );
    let mut env = pqvcs_cli_git::git::binary::test_support::EnvGuard::new();
    env.set("ORD_GIT", &wrapper);
    let git = Git::find(&scratch.work).unwrap();
    let _ = fs::write(&log_path, "");
    (bin_dir, env, log_path, git)
}

#[cfg(unix)]
fn logged_calls(log_path: &Path) -> Vec<String> {
    fs::read_to_string(log_path)
        .unwrap_or_default()
        .lines()
        .filter(|l| !l.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

#[cfg(unix)]
#[test]
fn read_state_fallback_resolves_head_states_in_one_spawn_on_reftable() {
    if !git_version_at_least(2, 45) {
        return;
    }
    let scratch = init_repo("reftable-read-state-one-spawn", &["--ref-format=reftable"]);
    let Some(real) = find_git(&scratch) else {
        return;
    };
    let (_bin_dir, _env, log_path, git) =
        logging_git_wrapper(&scratch, &real, "refs-read-fallback", None);
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Reftable);

    // 1. Unborn HEAD: at most 2 Git spawns (for-each-ref + symbolic-ref).
    let _ = fs::write(&log_path, "");
    let unborn = read_state_fallback(&scratch.git_dir(), &cfg, &git).unwrap();
    assert_eq!(unborn.head, HeadState::Unborn(b"refs/heads/main".to_vec()));
    assert_eq!(unborn.head_commit(), None);
    let calls = logged_calls(&log_path);
    assert!(
        calls.len() <= 2,
        "unborn read_state_fallback must spawn at most 2 git processes; got:\n{calls:#?}"
    );
    assert!(
        calls.iter().any(|c| c.contains("--include-root-refs")),
        "expected --include-root-refs in for-each-ref call; got:\n{calls:#?}"
    );

    // 2. Attached managed HEAD: exactly 1 Git spawn.
    let first = commit_file(&scratch, "a.txt", "first");
    let _ = fs::write(&log_path, "");
    let attached = read_state_fallback(&scratch.git_dir(), &cfg, &git).unwrap();
    assert_eq!(
        attached.head,
        HeadState::Attached(b"refs/heads/main".to_vec())
    );
    assert_eq!(attached.head_commit(), Some(&first));
    let calls = logged_calls(&log_path);
    assert_eq!(
        calls.len(),
        1,
        "attached managed read_state_fallback must spawn 1 git process; got:\n{calls:#?}"
    );

    // 3. Attached unmanaged HEAD pointing to commit: exactly 1 Git spawn.
    let first_hex = hex::encode(first.bytes());
    git_ok(&scratch, &["update-ref", "refs/custom/branch", &first_hex]);
    git_ok(&scratch, &["symbolic-ref", "HEAD", "refs/custom/branch"]);
    let _ = fs::write(&log_path, "");
    let unmanaged = read_state_fallback(&scratch.git_dir(), &cfg, &git).unwrap();
    assert_eq!(
        unmanaged.head,
        HeadState::Attached(b"refs/custom/branch".to_vec())
    );
    assert_eq!(unmanaged.head_commit(), Some(&first));
    assert_eq!(unmanaged.head_commit, Some(first.clone()));
    let calls = logged_calls(&log_path);
    assert_eq!(
        calls.len(),
        1,
        "attached unmanaged read_state_fallback must spawn 1 git process; got:\n{calls:#?}"
    );

    // 4. Attached unmanaged HEAD pointing to annotated tag of commit: 1 Git spawn.
    git_ok(
        &scratch,
        &["tag", "-a", "v1", "-m", "annotated", &first_hex],
    );
    let tag_hex = output_text(&git_ok(&scratch, &["rev-parse", "refs/tags/v1"]));
    git_ok(&scratch, &["update-ref", "refs/custom/tagref", &tag_hex]);
    git_ok(&scratch, &["symbolic-ref", "HEAD", "refs/custom/tagref"]);
    let _ = fs::write(&log_path, "");
    let unmanaged_tag = read_state_fallback(&scratch.git_dir(), &cfg, &git).unwrap();
    assert_eq!(
        unmanaged_tag.head,
        HeadState::Attached(b"refs/custom/tagref".to_vec())
    );
    assert_eq!(unmanaged_tag.head_commit(), Some(&first));
    let calls = logged_calls(&log_path);
    assert_eq!(
        calls.len(),
        1,
        "attached unmanaged annotated-tag read_state_fallback must spawn 1 git process; got:\n{calls:#?}"
    );

    // 5. Attached unmanaged HEAD pointing to blob (non-commit): Unborn in 1 Git spawn.
    let blob_hex = output_text(&git_ok(&scratch, &["rev-parse", "refs/heads/main:a.txt"]));
    git_ok(&scratch, &["update-ref", "refs/custom/blobref", &blob_hex]);
    git_ok(&scratch, &["symbolic-ref", "HEAD", "refs/custom/blobref"]);
    let _ = fs::write(&log_path, "");
    let unmanaged_blob = read_state_fallback(&scratch.git_dir(), &cfg, &git).unwrap();
    assert_eq!(
        unmanaged_blob.head,
        HeadState::Unborn(b"refs/custom/blobref".to_vec())
    );
    assert_eq!(unmanaged_blob.head_commit(), None);
    let calls = logged_calls(&log_path);
    assert_eq!(
        calls.len(),
        1,
        "attached unmanaged blob read_state_fallback must spawn 1 git process; got:\n{calls:#?}"
    );

    // 6. Detached HEAD: exactly 1 Git spawn.
    git_ok(&scratch, &["checkout", "-q", "--detach", &first_hex]);
    let _ = fs::write(&log_path, "");
    let detached = read_state_fallback(&scratch.git_dir(), &cfg, &git).unwrap();
    assert_eq!(detached.head, HeadState::Detached(first.clone()));
    assert_eq!(detached.head_commit(), Some(&first));
    let calls = logged_calls(&log_path);
    assert_eq!(
        calls.len(),
        1,
        "detached read_state_fallback must spawn 1 git process; got:\n{calls:#?}"
    );

    // 7. Chained branch alias HEAD -> refs/heads/alias -> refs/heads/main preserves 1-level target.
    git_ok(
        &scratch,
        &["symbolic-ref", "refs/heads/alias", "refs/heads/main"],
    );
    git_ok(&scratch, &["symbolic-ref", "HEAD", "refs/heads/alias"]);
    let aliased = read_state_fallback(&scratch.git_dir(), &cfg, &git).unwrap();
    assert_eq!(
        aliased.head,
        HeadState::Attached(b"refs/heads/alias".to_vec())
    );
}

#[cfg(unix)]
#[test]
fn read_state_fallback_gates_include_root_refs_on_git_2_45() {
    let scratch = init_scratch("read-state-legacy-2-44");
    let first = commit_file(&scratch, "a.txt", "first");
    let Some(real) = find_git(&scratch) else {
        return;
    };
    let (_bin_dir, _env, log_path, git) =
        logging_git_wrapper(&scratch, &real, "refs-read-2-44", Some("2.44.0"));
    assert_eq!(git.version(), (2, 44, 0));
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);

    let _ = fs::write(&log_path, "");
    let state = read_state_fallback(&scratch.git_dir(), &cfg, &git).unwrap();
    assert_eq!(state.head, HeadState::Attached(b"refs/heads/main".to_vec()));
    assert_eq!(state.head_commit(), Some(&first));
    let calls = logged_calls(&log_path);
    assert!(
        !calls.iter().any(|c| c.contains("--include-root-refs")),
        "Git < 2.45 must not pass --include-root-refs; got:\n{calls:#?}"
    );
}

#[cfg(unix)]
#[test]
fn reftable_bulk_create_batches_absence_precheck_on_git_2_46_to_2_51() {
    if !git_version_at_least(2, 46) {
        return;
    }
    let scratch = init_repo("reftable-batch-absence", &["--ref-format=reftable"]);
    let first = commit_file(&scratch, "a.txt", "first");
    let Some(real) = find_git(&scratch) else {
        return;
    };
    let (_bin_dir, _env, log_path, git) =
        logging_git_wrapper(&scratch, &real, "refs-batch-2-51", Some("2.51.0"));
    assert_eq!(git.version(), (2, 51, 0));
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Reftable);

    // Bulk create 3 new refs: 1 symref-verify batch + 1 commit update-ref = 2 spawns, 0 symbolic-ref.
    let _ = fs::write(&log_path, "");
    let bulk_create = [
        RefUpdate {
            name: b"refs/heads/b1".to_vec(),
            new: Some(first.clone()),
            old: None,
        },
        RefUpdate {
            name: b"refs/heads/b2".to_vec(),
            new: Some(first.clone()),
            old: None,
        },
        RefUpdate {
            name: b"refs/heads/b3".to_vec(),
            new: Some(first.clone()),
            old: None,
        },
    ];
    transaction(&cfg, &git, &bulk_create, None, "bulk create").unwrap();
    let calls = logged_calls(&log_path);
    assert_eq!(
        calls.len(),
        2,
        "Git 2.46-2.51 Reftable bulk create must spawn 1 absence batch + 1 commit; got:\n{calls:#?}"
    );
    assert!(
        !calls.iter().any(|c| c.contains("symbolic-ref")),
        "Git 2.46-2.51 Reftable bulk create must not spawn symbolic-ref; got:\n{calls:#?}"
    );

    // Dangling symref among bulk creations is caught in 1 update-ref --stdin -z batch -> RefError::Moved.
    git_ok(
        &scratch,
        &["symbolic-ref", "refs/heads/dangling", "refs/heads/missing"],
    );
    let _ = fs::write(&log_path, "");
    let with_dangling = [
        RefUpdate {
            name: b"refs/heads/b4".to_vec(),
            new: Some(first.clone()),
            old: None,
        },
        RefUpdate {
            name: b"refs/heads/dangling".to_vec(),
            new: Some(first.clone()),
            old: None,
        },
        RefUpdate {
            name: b"refs/heads/b5".to_vec(),
            new: Some(first.clone()),
            old: None,
        },
    ];
    let err = transaction(&cfg, &git, &with_dangling, None, "bulk dangling");
    assert!(
        matches!(err, Err(RefError::Moved)),
        "dangling symref in bulk create must return RefError::Moved, got {err:?}"
    );
    let calls = logged_calls(&log_path);
    assert_eq!(
        calls.len(),
        1,
        "dangling symref detection must take exactly 1 update-ref --stdin -z batch; got:\n{calls:#?}"
    );
    assert!(
        calls[0].contains("update-ref") && calls[0].contains("--stdin"),
        "expected update-ref --stdin batch; got:\n{calls:#?}"
    );
    assert!(!ref_exists(&scratch, "refs/heads/b4"));
    assert!(!ref_exists(&scratch, "refs/heads/b5"));
}

#[cfg(unix)]
#[test]
fn detach_from_attached_and_unborn_unifies_when_referent_untouched_and_splits_when_touched() {
    if !git_version_at_least(2, 46) {
        return;
    }
    let scratch = init_repo("reftable-unified-detach", &["--ref-format=reftable"]);
    let first = commit_file(&scratch, "a.txt", "first");
    let second = commit_file(&scratch, "b.txt", "second");
    let Some(real) = find_git(&scratch) else {
        return;
    };
    let (_bin_dir, _env, log_path, git) =
        logging_git_wrapper(&scratch, &real, "refs-detach-reftable", None);
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Reftable);

    // 1. Unified Attached -> Detached when updates does not touch refs/heads/main.
    let _ = fs::write(&log_path, "");
    let updates = [RefUpdate {
        name: b"refs/heads/topic".to_vec(),
        new: Some(first.clone()),
        old: None,
    }];
    let head = HeadUpdate {
        old: HeadState::Attached(b"refs/heads/main".to_vec()),
        new: HeadState::Detached(first.clone()),
    };
    transaction(&cfg, &git, &updates, Some(&head), "unified detach").unwrap();
    let calls = logged_calls(&log_path);
    assert_eq!(
        read_head_link(&scratch.git_dir(), &cfg, &git).unwrap(),
        HeadLink::Detached(first.clone())
    );
    assert!(ref_exists(&scratch, "refs/heads/topic"));
    let update_ref_stdin_calls = calls
        .iter()
        .filter(|c| c.contains("update-ref") && c.contains("--stdin"))
        .count();
    let update_ref_no_deref_calls = calls
        .iter()
        .filter(|c| c.contains("update-ref") && c.contains("--no-deref"))
        .count();
    assert_eq!(
        update_ref_stdin_calls, 1,
        "unified detach must emit 1 update-ref --stdin -z spawn; got:\n{calls:#?}"
    );
    assert_eq!(
        update_ref_no_deref_calls, 0,
        "unified detach must not spawn separate update-ref --no-deref HEAD; got:\n{calls:#?}"
    );

    // 2. Unified Unborn -> Detached when updates does not touch refs/heads/unborn.
    git_ok(&scratch, &["symbolic-ref", "HEAD", "refs/heads/unborn"]);
    let _ = fs::write(&log_path, "");
    let updates_unborn = [RefUpdate {
        name: b"refs/heads/other".to_vec(),
        new: Some(second.clone()),
        old: None,
    }];
    let head_unborn = HeadUpdate {
        old: HeadState::Unborn(b"refs/heads/unborn".to_vec()),
        new: HeadState::Detached(second.clone()),
    };
    transaction(
        &cfg,
        &git,
        &updates_unborn,
        Some(&head_unborn),
        "unified unborn detach",
    )
    .unwrap();
    let calls = logged_calls(&log_path);
    assert_eq!(
        read_head_link(&scratch.git_dir(), &cfg, &git).unwrap(),
        HeadLink::Detached(second.clone())
    );
    assert!(ref_exists(&scratch, "refs/heads/other"));
    assert_eq!(
        calls
            .iter()
            .filter(|c| c.contains("update-ref") && c.contains("--stdin"))
            .count(),
        1,
        "unified unborn detach must emit 1 update-ref --stdin -z spawn; got:\n{calls:#?}"
    );
    assert_eq!(
        calls
            .iter()
            .filter(|c| c.contains("update-ref") && c.contains("--no-deref"))
            .count(),
        0,
        "unified unborn detach must not spawn separate update-ref --no-deref HEAD; got:\n{calls:#?}"
    );

    // 3. Split Attached -> Detached when updates DOES modify refs/heads/main.
    git_ok(&scratch, &["symbolic-ref", "HEAD", "refs/heads/main"]);
    let _ = fs::write(&log_path, "");
    let updates_touching = [RefUpdate {
        name: b"refs/heads/main".to_vec(),
        new: Some(first.clone()),
        old: Some(second.clone()),
    }];
    let head_split = HeadUpdate {
        old: HeadState::Attached(b"refs/heads/main".to_vec()),
        new: HeadState::Detached(second.clone()),
    };
    transaction(
        &cfg,
        &git,
        &updates_touching,
        Some(&head_split),
        "split detach",
    )
    .unwrap();
    let calls = logged_calls(&log_path);
    assert_eq!(
        read_head_link(&scratch.git_dir(), &cfg, &git).unwrap(),
        HeadLink::Detached(second.clone())
    );
    let state = read_state(&scratch.git_dir(), &cfg, &git).unwrap();
    assert_eq!(ref_get(&state.refs, b"refs/heads/main"), Some(&first));
    assert!(
        calls.len() <= 3,
        "split detach on Reftable must spawn at most 3 git processes; got:\n{calls:#?}"
    );
    assert!(
        !calls.iter().any(|c| c.contains("rev-parse")),
        "split detach touching HEAD referent must reuse u.new without rev-parse; got:\n{calls:#?}"
    );

    // 4. Split Attached -> Detached when updates DELETES refs/heads/main.
    git_ok(&scratch, &["symbolic-ref", "HEAD", "refs/heads/main"]);
    let _ = fs::write(&log_path, "");
    let updates_delete = [RefUpdate {
        name: b"refs/heads/main".to_vec(),
        new: None,
        old: Some(first.clone()),
    }];
    let head_split_delete = HeadUpdate {
        old: HeadState::Attached(b"refs/heads/main".to_vec()),
        new: HeadState::Detached(first.clone()),
    };
    transaction(
        &cfg,
        &git,
        &updates_delete,
        Some(&head_split_delete),
        "split detach delete",
    )
    .unwrap();
    let calls = logged_calls(&log_path);
    assert_eq!(
        read_head_link(&scratch.git_dir(), &cfg, &git).unwrap(),
        HeadLink::Detached(first.clone())
    );
    assert!(!ref_exists(&scratch, "refs/heads/main"));
    assert!(
        calls.len() <= 3,
        "split detach deleting HEAD referent must spawn at most 3 git processes; got:\n{calls:#?}"
    );
}

#[cfg(unix)]
#[test]
fn files_fallback_unified_detach_spawns_one_git_process() {
    if !git_version_at_least(2, 46) {
        return;
    }
    let scratch = init_scratch("files-fallback-unified-detach");
    let first = commit_file(&scratch, "a.txt", "first");
    // Pack `packed` and a tag, then strip the `peeled` trait from packed-refs so
    // Files falls back to Git while `git update-ref --stdin` still applies cleanly.
    git_ok(&scratch, &["branch", "packed"]);
    git_ok(&scratch, &["tag", "v1"]);
    git_ok(&scratch, &["pack-refs", "--all"]);
    let packed_path = scratch.git_dir().join("packed-refs");
    let packed_text = fs::read_to_string(&packed_path).unwrap();
    let stripped: String = packed_text
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| format!("{line}\n"))
        .collect();
    fs::write(&packed_path, stripped).unwrap();
    let _second = commit_file(&scratch, "b.txt", "second");
    let Some(real) = find_git(&scratch) else {
        return;
    };
    let (_bin_dir, _env, log_path, git) =
        logging_git_wrapper(&scratch, &real, "refs-detach-files-fb", None);
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);

    let _ = fs::write(&log_path, "");
    let updates = [RefUpdate {
        name: b"refs/heads/packed".to_vec(),
        new: None,
        old: Some(first.clone()),
    }];
    let head = HeadUpdate {
        old: HeadState::Attached(b"refs/heads/main".to_vec()),
        new: HeadState::Detached(first.clone()),
    };
    transaction(&cfg, &git, &updates, Some(&head), "files fallback detach").unwrap();
    let calls = logged_calls(&log_path);
    assert_eq!(
        read_files_head_link(&scratch.git_dir()).unwrap(),
        HeadLink::Detached(first)
    );
    assert!(!ref_exists(&scratch, "refs/heads/packed"));
    assert_eq!(
        calls.len(),
        1,
        "Files fallback unified detach must spawn exactly 1 git process; got:\n{calls:#?}"
    );
    assert!(
        calls[0].contains("update-ref") && calls[0].contains("--stdin"),
        "expected update-ref --stdin; got:\n{calls:#?}"
    );
}

#[test]
fn concurrent_head_change_returns_moved_for_unified_and_split_detach_on_reftable() {
    if !git_version_at_least(2, 46) {
        return;
    }
    let scratch = init_repo("reftable-detach-moved", &["--ref-format=reftable"]);
    let first = commit_file(&scratch, "a.txt", "first");
    let second = commit_file(&scratch, "b.txt", "second");
    git_ok(&scratch, &["branch", "other"]);
    let Some(git) = find_git(&scratch) else {
        return;
    };
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Reftable);

    // Concurrent HEAD move to `other` before unified detach from `main`.
    git_ok(&scratch, &["symbolic-ref", "HEAD", "refs/heads/other"]);
    let updates_unified = [RefUpdate {
        name: b"refs/heads/created1".to_vec(),
        new: Some(first.clone()),
        old: None,
    }];
    let stale_unified = HeadUpdate {
        old: HeadState::Attached(b"refs/heads/main".to_vec()),
        new: HeadState::Detached(first.clone()),
    };
    let err = transaction(
        &cfg,
        &git,
        &updates_unified,
        Some(&stale_unified),
        "stale unified detach",
    );
    assert!(
        matches!(err, Err(RefError::Moved)),
        "concurrent HEAD move on unified detach must return RefError::Moved, got {err:?}"
    );
    assert!(!ref_exists(&scratch, "refs/heads/created1"));
    assert_eq!(
        read_head_link(&scratch.git_dir(), &cfg, &git).unwrap(),
        HeadLink::Symbolic(b"refs/heads/other".to_vec())
    );

    // Concurrent HEAD move before split detach (where updates touches refs/heads/main).
    let updates_split = [RefUpdate {
        name: b"refs/heads/main".to_vec(),
        new: Some(first.clone()),
        old: Some(second.clone()),
    }];
    let stale_split = HeadUpdate {
        old: HeadState::Attached(b"refs/heads/main".to_vec()),
        new: HeadState::Detached(first.clone()),
    };
    let err = transaction(
        &cfg,
        &git,
        &updates_split,
        Some(&stale_split),
        "stale split detach",
    );
    assert!(
        matches!(err, Err(RefError::Moved)),
        "concurrent HEAD move on split detach must return RefError::Moved, got {err:?}"
    );
    let state = read_state(&scratch.git_dir(), &cfg, &git).unwrap();
    assert_eq!(ref_get(&state.refs, b"refs/heads/main"), Some(&second));
    assert_eq!(
        read_head_link(&scratch.git_dir(), &cfg, &git).unwrap(),
        HeadLink::Symbolic(b"refs/heads/other".to_vec())
    );

    // Concurrent HEAD move from detached before unified detach from unborn.
    let first_hex = hex::encode(first.bytes());
    git_ok(&scratch, &["checkout", "-q", "--detach", &first_hex]);
    let updates_unborn = [RefUpdate {
        name: b"refs/heads/created2".to_vec(),
        new: Some(second.clone()),
        old: None,
    }];
    let stale_unborn = HeadUpdate {
        old: HeadState::Unborn(b"refs/heads/unborn".to_vec()),
        new: HeadState::Detached(second),
    };
    let err = transaction(
        &cfg,
        &git,
        &updates_unborn,
        Some(&stale_unborn),
        "stale unborn detach",
    );
    assert!(
        matches!(err, Err(RefError::Moved)),
        "concurrent HEAD move on unborn detach must return RefError::Moved, got {err:?}"
    );
    assert!(!ref_exists(&scratch, "refs/heads/created2"));
    assert_eq!(
        read_head_link(&scratch.git_dir(), &cfg, &git).unwrap(),
        HeadLink::Detached(first)
    );
}
