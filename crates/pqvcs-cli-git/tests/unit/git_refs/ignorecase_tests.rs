use pqvcs_cli_git::git::binary::test_support::{EnvGuard, TestDir};

use super::{
    commit_file, find_git, fs, init_scratch, logging_git_wrapper, read_head_and_commit, read_state,
    test_config, CliError, Git, HeadState, ObjectFormat, RefStorage, MAX_REF_FILE_BYTES,
};

#[test]
fn ignorecase_read_head_and_commit_resolves_loose_ref_with_read_state_parity() {
    let scratch = init_scratch("ignorecase-head-and-commit-loose");
    let first = commit_file(&scratch, "x", "first");
    let git_dir = scratch.git_dir();
    fs::write(git_dir.join("HEAD"), b"ref: refs/heads/Main\n").unwrap();
    let Some(git) = find_git(&scratch) else {
        return;
    };
    let attached = (
        HeadState::Attached(b"refs/heads/main".to_vec()),
        Some(first.clone()),
    );
    let unborn = (HeadState::Unborn(b"refs/heads/Main".to_vec()), None);

    let mut ignorecase_cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
    ignorecase_cfg.ignorecase = true;
    let state = read_state(&git_dir, &ignorecase_cfg, &git).unwrap();
    let head_and_commit = read_head_and_commit(&git_dir, &ignorecase_cfg, &git).unwrap();
    assert_eq!(head_and_commit, attached);
    assert_eq!(
        head_and_commit,
        (state.head.clone(), state.head_commit().cloned())
    );

    let case_sensitive_fs = !git_dir.join("refs").join("heads").join("Main").exists();
    if case_sensitive_fs {
        let mut exact_cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
        exact_cfg.ignorecase = false;
        let exact_state = read_state(&git_dir, &exact_cfg, &git).unwrap();
        let exact_head = read_head_and_commit(&git_dir, &exact_cfg, &git).unwrap();
        assert_eq!(exact_head, unborn);
        assert_eq!(
            exact_head,
            (exact_state.head.clone(), exact_state.head_commit().cloned())
        );
    }

    // Nested mixed-case branch path resolves to canonical on-disk spelling.
    let nested_dir = git_dir.join("refs").join("heads").join("feature");
    fs::create_dir_all(&nested_dir).unwrap();
    let first_hex = hex::encode(first.bytes());
    fs::write(nested_dir.join("Sub"), format!("{first_hex}\n")).unwrap();
    fs::write(git_dir.join("HEAD"), b"ref: refs/heads/Feature/sub\n").unwrap();
    let nested_state = read_state(&git_dir, &ignorecase_cfg, &git).unwrap();
    let nested_head = read_head_and_commit(&git_dir, &ignorecase_cfg, &git).unwrap();
    assert_eq!(
        nested_head,
        (
            HeadState::Attached(b"refs/heads/feature/Sub".to_vec()),
            Some(first.clone()),
        )
    );
    assert_eq!(
        nested_head,
        (
            nested_state.head.clone(),
            nested_state.head_commit().cloned()
        )
    );

    // Loose ref takes precedence over a differently-cased packed-refs entry.
    fs::write(git_dir.join("HEAD"), b"ref: refs/heads/main\n").unwrap();
    let second = commit_file(&scratch, "y", "second");
    let second_hex = hex::encode(second.bytes());
    fs::write(
        git_dir.join("packed-refs"),
        format!("# pack-refs with: peeled fully-peeled sorted\n{first_hex} refs/heads/Main\n"),
    )
    .unwrap();
    fs::write(
        git_dir.join("refs").join("heads").join("main"),
        format!("{second_hex}\n"),
    )
    .unwrap();
    fs::write(git_dir.join("HEAD"), b"ref: refs/heads/Main\n").unwrap();
    let precedence_state = read_state(&git_dir, &ignorecase_cfg, &git).unwrap();
    let precedence_head = read_head_and_commit(&git_dir, &ignorecase_cfg, &git).unwrap();
    assert_eq!(
        precedence_head,
        (
            HeadState::Attached(b"refs/heads/main".to_vec()),
            Some(second.clone()),
        )
    );
    assert_eq!(
        precedence_head,
        (
            precedence_state.head.clone(),
            precedence_state.head_commit().cloned(),
        )
    );

    // Symbolic loose ref delegates to state fallback with read_state parity.
    fs::write(
        git_dir.join("refs").join("heads").join("alias"),
        b"ref: refs/heads/main\n",
    )
    .unwrap();
    fs::write(git_dir.join("HEAD"), b"ref: refs/heads/Alias\n").unwrap();
    let sym_state = read_state(&git_dir, &ignorecase_cfg, &git).unwrap();
    let sym_head = read_head_and_commit(&git_dir, &ignorecase_cfg, &git).unwrap();
    assert_eq!(
        sym_head,
        (sym_state.head.clone(), sym_state.head_commit().cloned())
    );

    // Ambiguous folded loose refs delegate to state fallback with read_state parity.
    if case_sensitive_fs {
        fs::write(
            git_dir.join("refs").join("heads").join("Main"),
            format!("{first_hex}\n"),
        )
        .unwrap();
        fs::write(git_dir.join("HEAD"), b"ref: refs/heads/MAIN\n").unwrap();
        let ambig_state = read_state(&git_dir, &ignorecase_cfg, &git).unwrap();
        let ambig_head = read_head_and_commit(&git_dir, &ignorecase_cfg, &git).unwrap();
        assert_eq!(
            ambig_head,
            (ambig_state.head.clone(), ambig_state.head_commit().cloned())
        );
    }

    // Oversized loose ref preserves CliError::GitData.
    let huge_path = git_dir.join("refs").join("heads").join("huge");
    fs::write(&huge_path, vec![b'a'; (MAX_REF_FILE_BYTES as usize) + 1]).unwrap();
    fs::write(git_dir.join("HEAD"), b"ref: refs/heads/Huge\n").unwrap();
    let err = read_head_and_commit(&git_dir, &ignorecase_cfg, &git).unwrap_err();
    assert!(
        matches!(err, CliError::GitData(_)),
        "expected GitData for oversized loose ref, got {err:?}"
    );

    // Symlink loose ref preserves CliError::GitData.
    #[cfg(unix)]
    {
        let link_path = git_dir.join("refs").join("heads").join("linked");
        std::os::unix::fs::symlink(scratch.root.join("missing-loose-ref"), &link_path).unwrap();
        fs::write(git_dir.join("HEAD"), b"ref: refs/heads/Linked\n").unwrap();
        let err = read_head_and_commit(&git_dir, &ignorecase_cfg, &git).unwrap_err();
        assert!(
            matches!(err, CliError::GitData(_)),
            "expected GitData for symlink loose ref, got {err:?}"
        );
    }
}

#[test]
fn ignorecase_exact_loose_ref_probes_directly_without_scanning_heads_dir() {
    let scratch = init_scratch("ignorecase-direct-loose-probe");
    let first = commit_file(&scratch, "a.txt", "first");
    let second = commit_file(&scratch, "b.txt", "second");
    let first_hex = hex::encode(first.bytes());
    let second_hex = hex::encode(second.bytes());
    let git_dir = scratch.git_dir();

    let bin_dir = TestDir::new_executable("refs-ignorecase-direct-wrap");
    let log_path = bin_dir.path().join("git-spawns.log");
    let wrapper = logging_git_wrapper(bin_dir.path(), &log_path);
    let mut env = EnvGuard::new();
    env.set("ORD_GIT", &wrapper);

    let git = Git::find(&scratch.work).unwrap();
    let mut ignorecase_cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
    ignorecase_cfg.ignorecase = true;

    // 1. Exact-case loose ref hit resolves with 0 Git spawns and without reading `.git/refs/heads`.
    fs::write(git_dir.join("HEAD"), b"ref: refs/heads/main\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        use std::path::PathBuf;

        struct RestoreDirMode {
            dir: PathBuf,
        }
        impl Drop for RestoreDirMode {
            fn drop(&mut self) {
                let _ = fs::set_permissions(&self.dir, fs::Permissions::from_mode(0o755));
            }
        }

        let heads_dir = git_dir.join("refs").join("heads");
        let _restore = RestoreDirMode {
            dir: heads_dir.clone(),
        };
        fs::set_permissions(&heads_dir, fs::Permissions::from_mode(0o111)).unwrap();
        let read_dir_blocked = fs::read_dir(&heads_dir).is_err();

        fs::write(&log_path, "").unwrap();
        let direct_head = read_head_and_commit(&git_dir, &ignorecase_cfg, &git).unwrap();
        let logged = fs::read_to_string(&log_path).unwrap();
        assert!(
            logged.is_empty(),
            "direct loose probe must not spawn git; got:\n{logged}"
        );
        assert_eq!(
            direct_head,
            (
                HeadState::Attached(b"refs/heads/main".to_vec()),
                Some(second.clone()),
            )
        );
        assert!(
            read_dir_blocked || fs::read_dir(&heads_dir).is_ok(),
            "sanity check for directory permissions"
        );
    }

    let state = read_state(&git_dir, &ignorecase_cfg, &git).unwrap();
    let head = read_head_and_commit(&git_dir, &ignorecase_cfg, &git).unwrap();
    assert_eq!(head, (state.head.clone(), state.head_commit().cloned()));

    // 2. On case-sensitive filesystems, exact-case loose ref beats differently-cased sibling.
    let case_sensitive_fs = !git_dir.join("refs").join("heads").join("Main").exists();
    if case_sensitive_fs {
        fs::write(
            git_dir.join("refs").join("heads").join("Main"),
            format!("{first_hex}\n"),
        )
        .unwrap();
        fs::write(git_dir.join("HEAD"), b"ref: refs/heads/Main\n").unwrap();
        fs::write(&log_path, "").unwrap();
        let exact_head = read_head_and_commit(&git_dir, &ignorecase_cfg, &git).unwrap();
        let logged = fs::read_to_string(&log_path).unwrap();
        assert!(
            logged.is_empty(),
            "exact-case loose ref hit must not spawn git; got:\n{logged}"
        );
        assert_eq!(
            exact_head,
            (
                HeadState::Attached(b"refs/heads/Main".to_vec()),
                Some(first.clone()),
            )
        );
        fs::remove_file(git_dir.join("refs").join("heads").join("Main")).unwrap();
    }

    // 3. Exact-case symbolic loose ref delegates to state fallback with read_state parity.
    fs::write(
        git_dir.join("refs").join("heads").join("exact-alias"),
        b"ref: refs/heads/main\n",
    )
    .unwrap();
    fs::write(git_dir.join("HEAD"), b"ref: refs/heads/exact-alias\n").unwrap();
    let sym_state = read_state(&git_dir, &ignorecase_cfg, &git).unwrap();
    let sym_head = read_head_and_commit(&git_dir, &ignorecase_cfg, &git).unwrap();
    assert_eq!(
        sym_head,
        (sym_state.head.clone(), sym_state.head_commit().cloned())
    );
    assert_eq!(
        sym_head,
        (
            HeadState::Attached(b"refs/heads/exact-alias".to_vec()),
            Some(second),
        )
    );

    // 4. Exact-case oversized and symlink loose refs preserve CliError::GitData.
    let huge_exact = git_dir.join("refs").join("heads").join("huge-exact");
    fs::write(&huge_exact, vec![b'a'; (MAX_REF_FILE_BYTES as usize) + 1]).unwrap();
    fs::write(git_dir.join("HEAD"), b"ref: refs/heads/huge-exact\n").unwrap();
    let err = read_head_and_commit(&git_dir, &ignorecase_cfg, &git).unwrap_err();
    assert!(
        matches!(err, CliError::GitData(_)),
        "expected GitData for exact-case oversized loose ref, got {err:?}"
    );

    #[cfg(unix)]
    {
        let link_exact = git_dir.join("refs").join("heads").join("link-exact");
        std::os::unix::fs::symlink(scratch.root.join("missing-exact"), &link_exact).unwrap();
        fs::write(git_dir.join("HEAD"), b"ref: refs/heads/link-exact\n").unwrap();
        let err = read_head_and_commit(&git_dir, &ignorecase_cfg, &git).unwrap_err();
        assert!(
            matches!(err, CliError::GitData(_)),
            "expected GitData for exact-case symlink loose ref, got {err:?}"
        );
    }
    let _ = second_hex;
}
