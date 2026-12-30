#![allow(clippy::unwrap_used, clippy::expect_used)]

use pqvcs_cli_git::git::binary::test_support::{EnvGuard, TestDir};

#[cfg(unix)]
use super::make_fifo;
use super::{
    commit_file, fs, git_ok, init_scratch, logging_git_wrapper, output_text, read_head_and_commit,
    read_state, test_config, CliError, Git, GitId, HeadState, ObjectFormat, RefStorage,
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

#[test]
fn sorted_packed_refs_exact_and_folded_lookup_with_peeled_tags_and_parity() {
    let scratch = init_scratch("packed-head-sorted-binary-search");
    let first = commit_file(&scratch, "a.txt", "first");
    let second = commit_file(&scratch, "b.txt", "second");
    let first_hex = hex::encode(first.bytes());
    let second_hex = hex::encode(second.bytes());
    git_ok(&scratch, &["tag", "-a", "-m", "annotated v1", "v1.0"]);
    let tag_obj_hex = output_text(&git_ok(&scratch, &["rev-parse", "refs/tags/v1.0"]));
    assert_ne!(tag_obj_hex, second_hex);
    git_ok(&scratch, &["pack-refs", "--all"]);

    let git_dir = scratch.git_dir();
    let packed_path = git_dir.join("packed-refs");
    let _ = fs::remove_file(git_dir.join("refs/heads/main"));
    let _ = fs::remove_file(git_dir.join("refs/tags/v1.0"));

    // Build a strictly sorted packed-refs file with 120 branches, mixed-case siblings,
    // a peeled annotated tag, and a lightweight tag.
    let mut entries: Vec<(String, String, Option<String>)> = Vec::new();
    for i in 0..=120usize {
        let oid = if i % 2 == 0 { &first_hex } else { &second_hex };
        entries.push((format!("refs/heads/branch-{i:03}"), oid.clone(), None));
    }
    entries.push(("refs/heads/Mixed".to_owned(), first_hex.clone(), None));
    entries.push(("refs/heads/mixed".to_owned(), second_hex.clone(), None));
    entries.push((
        "refs/tags/v1.0".to_owned(),
        tag_obj_hex.clone(),
        Some(second_hex.clone()),
    ));
    entries.push(("refs/tags/v1.0-light".to_owned(), first_hex.clone(), None));
    entries.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));

    let mut content = String::from("# pack-refs with: peeled fully-peeled sorted \n");
    for (name, oid, peeled) in &entries {
        content.push_str(&format!("{oid} {name}\n"));
        if let Some(p) = peeled {
            content.push_str(&format!("^{p}\n"));
        }
    }
    fs::write(&packed_path, &content).unwrap();

    let bin_dir = TestDir::new_executable("refs-packed-head-sorted-wrap");
    let log_path = bin_dir.path().join("git-spawns.log");
    let wrapper = logging_git_wrapper(bin_dir.path(), &log_path);
    let mut env = EnvGuard::new();
    env.set("ORD_GIT", &wrapper);

    let git = Git::find(&scratch.work).unwrap();
    let cs_cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
    let mut ic_cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
    ic_cfg.ignorecase = true;

    // 1. Exact binary search hits at start, middle, end, missing, peeled tag, and lightweight tag.
    let cases: &[(&str, Option<(&str, &GitId)>)] = &[
        (
            "refs/heads/branch-000",
            Some(("refs/heads/branch-000", &first)),
        ),
        (
            "refs/heads/branch-060",
            Some(("refs/heads/branch-060", &first)),
        ),
        (
            "refs/heads/branch-061",
            Some(("refs/heads/branch-061", &second)),
        ),
        (
            "refs/heads/branch-120",
            Some(("refs/heads/branch-120", &first)),
        ),
        ("refs/heads/missing", None),
        ("refs/tags/v1.0", Some(("refs/tags/v1.0", &second))),
        (
            "refs/tags/v1.0-light",
            Some(("refs/tags/v1.0-light", &first)),
        ),
    ];
    for &(target, expected) in cases {
        fs::write(git_dir.join("HEAD"), format!("ref: {target}\n")).unwrap();
        fs::write(&log_path, "").unwrap();
        let got = read_head_and_commit(&git_dir, &cs_cfg, &git).unwrap();
        let logged = fs::read_to_string(&log_path).unwrap();
        assert!(
            logged.is_empty(),
            "sorted packed-refs lookup for {target} must not spawn git; got:\n{logged}"
        );
        let expected_pair = match expected {
            Some((name, id)) => (
                HeadState::Attached(name.as_bytes().to_vec()),
                Some(id.clone()),
            ),
            None => (HeadState::Unborn(target.as_bytes().to_vec()), None),
        };
        assert_eq!(got, expected_pair, "mismatch for {target}");
        let state = read_state(&git_dir, &cs_cfg, &git).unwrap();
        assert_eq!(
            got,
            (state.head.clone(), state.head_commit().cloned()),
            "read_state parity mismatch for {target}"
        );
    }

    // 2. Ignorecase exact hit beats folded sibling, folded miss scans to canonical spelling,
    //    folded tie picks lexicographically smallest, and folded peeled tag peels cleanly.
    let ic_cases: &[(&str, &str, &GitId)] = &[
        ("refs/heads/mixed", "refs/heads/mixed", &second),
        ("refs/heads/BRANCH-060", "refs/heads/branch-060", &first),
        ("refs/heads/MIXED", "refs/heads/Mixed", &first),
        ("refs/tags/V1.0", "refs/tags/v1.0", &second),
    ];
    for &(head_target, canonical, expected_id) in ic_cases {
        fs::write(git_dir.join("HEAD"), format!("ref: {head_target}\n")).unwrap();
        fs::write(&log_path, "").unwrap();
        let got = read_head_and_commit(&git_dir, &ic_cfg, &git).unwrap();
        let logged = fs::read_to_string(&log_path).unwrap();
        assert!(
            logged.is_empty(),
            "ignorecase sorted packed-refs lookup for {head_target} must not spawn git; got:\n{logged}"
        );
        assert_eq!(
            got,
            (
                HeadState::Attached(canonical.as_bytes().to_vec()),
                Some(expected_id.clone()),
            ),
            "ignorecase mismatch for {head_target}"
        );
        let state = read_state(&git_dir, &ic_cfg, &git).unwrap();
        assert_eq!(
            got,
            (state.head.clone(), state.head_commit().cloned()),
            "ignorecase read_state parity mismatch for {head_target}"
        );
    }
}

#[test]
fn unsorted_and_malformed_packed_refs_preserve_parity_and_fallback() {
    let scratch = init_scratch("packed-head-unsorted-and-malformed");
    let first = commit_file(&scratch, "a.txt", "first");
    let second = commit_file(&scratch, "b.txt", "second");
    let first_hex = hex::encode(first.bytes());
    let second_hex = hex::encode(second.bytes());
    git_ok(&scratch, &["tag", "-a", "-m", "annotated v2", "v2.0"]);
    let tag_obj_hex = output_text(&git_ok(&scratch, &["rev-parse", "refs/tags/v2.0"]));
    git_ok(&scratch, &["pack-refs", "--all"]);

    let git_dir = scratch.git_dir();
    let packed_path = git_dir.join("packed-refs");
    let _ = fs::remove_file(git_dir.join("refs/heads/main"));
    let _ = fs::remove_file(git_dir.join("refs/tags/v2.0"));

    let bin_dir = TestDir::new_executable("refs-packed-head-unsorted-wrap");
    let log_path = bin_dir.path().join("git-spawns.log");
    let wrapper = logging_git_wrapper(bin_dir.path(), &log_path);
    let mut env = EnvGuard::new();
    env.set("ORD_GIT", &wrapper);

    let git = Git::find(&scratch.work).unwrap();
    let cs_cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
    let mut ic_cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
    ic_cfg.ignorecase = true;

    // 1. Unsorted packed-refs with `peeled` trait (no `sorted`) resolves in one pass with 0 spawns.
    fs::write(
        &packed_path,
        format!(
            "# pack-refs with: peeled\n\
             {second_hex} refs/heads/zeta\n\
             {tag_obj_hex} refs/tags/v2.0\n\
             ^{second_hex}\n\
             {first_hex} refs/heads/alpha\n"
        ),
    )
    .unwrap();
    for (target, cfg, expected_name, expected_id) in [
        ("refs/heads/alpha", &cs_cfg, "refs/heads/alpha", &first),
        ("refs/heads/ZETA", &ic_cfg, "refs/heads/zeta", &second),
        ("refs/tags/v2.0", &cs_cfg, "refs/tags/v2.0", &second),
    ] {
        fs::write(git_dir.join("HEAD"), format!("ref: {target}\n")).unwrap();
        fs::write(&log_path, "").unwrap();
        let got = read_head_and_commit(&git_dir, cfg, &git).unwrap();
        let logged = fs::read_to_string(&log_path).unwrap();
        assert!(
            logged.is_empty(),
            "unsorted packed-refs lookup for {target} must not spawn git; got:\n{logged}"
        );
        assert_eq!(
            got,
            (
                HeadState::Attached(expected_name.as_bytes().to_vec()),
                Some(expected_id.clone()),
            )
        );
        let state = read_state(&git_dir, cfg, &git).unwrap();
        assert_eq!(got, (state.head.clone(), state.head_commit().cloned()));
    }

    // 2. Sorted packed-refs with a malformed peeled line on the matched tag falls back to git.
    fs::write(
        &packed_path,
        format!(
            "# pack-refs with: peeled fully-peeled sorted\n\
             {first_hex} refs/heads/alpha\n\
             {tag_obj_hex} refs/tags/v2.0\n\
             ^not-a-valid-peeled-oid\n"
        ),
    )
    .unwrap();
    fs::write(git_dir.join("HEAD"), b"ref: refs/tags/v2.0\n").unwrap();
    fs::write(&log_path, "").unwrap();
    let _ = read_head_and_commit(&git_dir, &cs_cfg, &git);
    let logged = fs::read_to_string(&log_path).unwrap();
    assert!(
        !logged.is_empty(),
        "malformed peeled line in sorted packed-refs must fall back to git"
    );
}
