#![allow(clippy::unwrap_used, clippy::expect_used)]

use pqvcs_cli_git::git::binary::test_support::{EnvGuard, TestDir};

#[cfg(unix)]
use super::make_fifo;
use super::{
    commit_file, fs, git_ok, init_scratch, logging_git_wrapper, read_head_and_commit, read_state,
    test_config, CliError, Git, HeadState, ObjectFormat, RefStorage,
};

#[test]
fn case_sensitive_read_head_and_commit_resolves_packed_ref_without_git() {
    let scratch = init_scratch("packed-head-case-sensitive-zero-spawn");
    let first = commit_file(&scratch, "a.txt", "first");
    git_ok(&scratch, &["checkout", "-q", "-b", "feature"]);
    let second = commit_file(&scratch, "b.txt", "second");
    git_ok(&scratch, &["pack-refs", "--all"]);

    let git_dir = scratch.git_dir();
    let packed_path = git_dir.join("packed-refs");
    assert!(packed_path.is_file());
    assert!(!git_dir.join("refs/heads/feature").exists());

    let bin_dir = TestDir::new_executable("refs-packed-head-cs-wrap");
    let log_path = bin_dir.path().join("git-spawns.log");
    let wrapper = logging_git_wrapper(bin_dir.path(), &log_path);
    let mut env = EnvGuard::new();
    env.set("ORD_GIT", &wrapper);

    let git = Git::find(&scratch.work).unwrap();
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);

    // 1. Packed branch resolves with 0 git spawns and matches read_state.
    fs::write(&log_path, "").unwrap();
    let head = read_head_and_commit(&git_dir, &cfg, &git).unwrap();
    let logged = fs::read_to_string(&log_path).unwrap();
    assert!(
        logged.is_empty(),
        "case-sensitive read_head_and_commit must not spawn git for packed ref; got:\n{logged}"
    );
    assert_eq!(
        head,
        (
            HeadState::Attached(b"refs/heads/feature".to_vec()),
            Some(second.clone()),
        )
    );
    let state = read_state(&git_dir, &cfg, &git).unwrap();
    assert_eq!(head, (state.head.clone(), state.head_commit().cloned()));

    // 2. Loose ref overrides packed ref with 0 git spawns.
    let first_hex = hex::encode(first.bytes());
    let second_hex = hex::encode(second.bytes());
    let loose_feature = git_dir.join("refs/heads/feature");
    fs::create_dir_all(loose_feature.parent().unwrap()).unwrap();
    fs::write(&loose_feature, format!("{first_hex}\n")).unwrap();
    fs::write(&log_path, "").unwrap();
    let loose_head = read_head_and_commit(&git_dir, &cfg, &git).unwrap();
    let logged = fs::read_to_string(&log_path).unwrap();
    assert!(
        logged.is_empty(),
        "loose ref override must not spawn git; got:\n{logged}"
    );
    assert_eq!(
        loose_head,
        (
            HeadState::Attached(b"refs/heads/feature".to_vec()),
            Some(first.clone()),
        )
    );
    fs::remove_file(&loose_feature).unwrap();

    // 3. Unpeeled tag in packed-refs triggers fallback to git and preserves parity.
    fs::write(
        &packed_path,
        format!("{second_hex} refs/heads/feature\n{first_hex} refs/tags/v1\n"),
    )
    .unwrap();
    fs::write(&log_path, "").unwrap();
    let fallback_head = read_head_and_commit(&git_dir, &cfg, &git).unwrap();
    assert_eq!(
        fallback_head,
        (
            HeadState::Attached(b"refs/heads/feature".to_vec()),
            Some(second.clone()),
        )
    );
    let logged = fs::read_to_string(&log_path).unwrap();
    assert!(
        !logged.is_empty(),
        "expected unpeeled packed-refs to fall back to git"
    );
    let fallback_state = read_state(&git_dir, &cfg, &git).unwrap();
    assert_eq!(
        fallback_head,
        (
            fallback_state.head.clone(),
            fallback_state.head_commit().cloned()
        )
    );

    // 4. Malformed packed-refs falls back to git (failing cleanly instead of panicking).
    fs::write(&packed_path, b"not-a-valid-oid refs/heads/feature\n").unwrap();
    fs::write(&log_path, "").unwrap();
    let malformed_err = read_head_and_commit(&git_dir, &cfg, &git).unwrap_err();
    assert!(
        matches!(malformed_err, CliError::Git { .. } | CliError::GitData(_)),
        "expected Git or GitData error for malformed packed-refs, got {malformed_err:?}"
    );
    let logged = fs::read_to_string(&log_path).unwrap();
    assert!(
        !logged.is_empty(),
        "expected malformed packed-refs to fall back to git"
    );

    // 5. Missing packed-refs returns HeadState::Unborn with 0 git spawns.
    fs::remove_file(&packed_path).unwrap();
    fs::write(&log_path, "").unwrap();
    let unborn = read_head_and_commit(&git_dir, &cfg, &git).unwrap();
    let logged = fs::read_to_string(&log_path).unwrap();
    assert!(
        logged.is_empty(),
        "missing packed-refs must not spawn git; got:\n{logged}"
    );
    assert_eq!(
        unborn,
        (HeadState::Unborn(b"refs/heads/feature".to_vec()), None)
    );

    // 6. Non-regular packed-refs (symlink and FIFO on Unix) fails closed with CliError::GitData.
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(scratch.root.join("missing-packed-refs"), &packed_path).unwrap();
        fs::write(&log_path, "").unwrap();
        let err = read_head_and_commit(&git_dir, &cfg, &git).unwrap_err();
        assert!(
            matches!(err, CliError::GitData(_)),
            "expected GitData for symlink packed-refs, got {err:?}"
        );
        assert!(fs::read_to_string(&log_path).unwrap().is_empty());
        fs::remove_file(&packed_path).unwrap();

        make_fifo(&packed_path);
        fs::write(&log_path, "").unwrap();
        let err = read_head_and_commit(&git_dir, &cfg, &git).unwrap_err();
        assert!(
            matches!(err, CliError::GitData(_)),
            "expected GitData for FIFO packed-refs, got {err:?}"
        );
        assert!(fs::read_to_string(&log_path).unwrap().is_empty());
    }
}

#[test]
fn ignorecase_read_head_and_commit_resolves_packed_ref_without_git() {
    let scratch = init_scratch("packed-head-ignorecase-zero-spawn");
    let first = commit_file(&scratch, "a.txt", "first");
    let second = commit_file(&scratch, "b.txt", "second");
    let first_hex = hex::encode(first.bytes());
    let second_hex = hex::encode(second.bytes());
    git_ok(&scratch, &["pack-refs", "--all"]);

    let git_dir = scratch.git_dir();
    let packed_path = git_dir.join("packed-refs");
    assert!(packed_path.is_file());
    assert!(!git_dir.join("refs/heads/main").exists());

    let bin_dir = TestDir::new_executable("refs-packed-head-ic-wrap");
    let log_path = bin_dir.path().join("git-spawns.log");
    let wrapper = logging_git_wrapper(bin_dir.path(), &log_path);
    let mut env = EnvGuard::new();
    env.set("ORD_GIT", &wrapper);

    let git = Git::find(&scratch.work).unwrap();
    let mut cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
    cfg.ignorecase = true;

    // 1. Exact-case match in packed-refs resolves with 0 git spawns and beats a folded sibling.
    fs::write(
        &packed_path,
        format!(
            "# pack-refs with: peeled fully-peeled sorted\n\
             {first_hex} refs/heads/Main\n\
             {second_hex} refs/heads/main\n"
        ),
    )
    .unwrap();
    fs::write(git_dir.join("HEAD"), b"ref: refs/heads/main\n").unwrap();
    fs::write(&log_path, "").unwrap();
    let exact_head = read_head_and_commit(&git_dir, &cfg, &git).unwrap();
    let logged = fs::read_to_string(&log_path).unwrap();
    assert!(
        logged.is_empty(),
        "ignorecase exact packed ref must not spawn git; got:\n{logged}"
    );
    assert_eq!(
        exact_head,
        (
            HeadState::Attached(b"refs/heads/main".to_vec()),
            Some(second.clone()),
        )
    );
    let exact_state = read_state(&git_dir, &cfg, &git).unwrap();
    assert_eq!(
        exact_head,
        (exact_state.head.clone(), exact_state.head_commit().cloned())
    );

    // 2. Folded-case match in packed-refs resolves to canonical spelling with 0 git spawns.
    fs::write(
        &packed_path,
        format!("# pack-refs with: peeled fully-peeled sorted\n{second_hex} refs/heads/main\n"),
    )
    .unwrap();
    fs::write(git_dir.join("HEAD"), b"ref: refs/heads/Main\n").unwrap();
    fs::write(&log_path, "").unwrap();
    let folded_head = read_head_and_commit(&git_dir, &cfg, &git).unwrap();
    let logged = fs::read_to_string(&log_path).unwrap();
    assert!(
        logged.is_empty(),
        "ignorecase folded packed ref must not spawn git; got:\n{logged}"
    );
    assert_eq!(
        folded_head,
        (
            HeadState::Attached(b"refs/heads/main".to_vec()),
            Some(second),
        )
    );
    let folded_state = read_state(&git_dir, &cfg, &git).unwrap();
    assert_eq!(
        folded_head,
        (
            folded_state.head.clone(),
            folded_state.head_commit().cloned()
        )
    );
}
