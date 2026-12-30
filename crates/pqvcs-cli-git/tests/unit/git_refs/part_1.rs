use super::{
    case_folding, commit_file, dangle_release, escape_bytes, expected_absence_holds,
    files_ref_present, files_state, find_git, fixed_id, fs, git_ok, git_version_at_least,
    id_from_hex, init_repo, init_scratch, loose_ref_text, moved_error, output_text, packed_refs,
    parse_for_each_ref, parse_symbolic_ref, read_files_state, read_state, ref_exists, ref_get,
    rev_parse, run_git, run_git_stdin, tag_symbolic_release, test_config, transaction,
    transaction_input, valid_ref_name, CliError, FastRead, HeadState, HeadUpdate, ObjectFormat,
    RefError, RefStorage, RefUpdate,
};

#[test]
fn files_ref_store_reads_packed_and_loose_override() {
    let scratch = init_scratch("packed-loose");
    let first = commit_file(&scratch, "x", "first");
    let first_hex = hex::encode(first.bytes());
    let second = commit_file(&scratch, "x", "second");
    let second_hex = hex::encode(second.bytes());
    git_ok(&scratch, &["branch", "topic", &first_hex]);
    git_ok(
        &scratch,
        &["update-ref", "refs/ord/parked/topic/1", &first_hex],
    );
    git_ok(&scratch, &["update-ref", "refs/ord/other", &first_hex]);
    git_ok(&scratch, &["pack-refs", "--all"]);
    assert!(
        !scratch.git_dir().join("refs/heads/topic").exists(),
        "test setup expected topic to be packed"
    );
    git_ok(&scratch, &["update-ref", "refs/heads/topic", &second_hex]);

    let state = files_state(&scratch);
    assert_eq!(
        ref_get(&state.refs, b"refs/heads/topic"),
        Some(&second),
        "the loose value must override the packed value"
    );
    assert_eq!(
        ref_get(&state.refs, b"refs/ord/parked/topic/1"),
        Some(&first)
    );
    assert_eq!(ref_get(&state.refs, b"refs/ord/other"), None);
    assert_eq!(state.head, HeadState::Attached(b"refs/heads/main".to_vec()));
}

#[test]
fn files_ref_store_reads_unborn_head() {
    let scratch = init_scratch("unborn");
    let state = files_state(&scratch);
    assert!(state.refs.is_empty());
    assert_eq!(state.head, HeadState::Unborn(b"refs/heads/main".to_vec()));
}

#[test]
fn unmanaged_refs_legacy_parked_file_is_ignored() {
    let scratch = init_scratch("legacy-parked-file");
    let id = commit_file(&scratch, "x", "x");
    let legacy = scratch.git_dir().join("refs").join(concat!("s", "or"));
    fs::create_dir_all(&legacy).unwrap();
    fs::write(legacy.join("parked"), hex::encode(id.bytes())).unwrap();
    let state = files_state(&scratch);
    assert!(ref_get(&state.refs, b"refs/ord/parked").is_none());
    assert_eq!(ref_get(&state.refs, b"refs/heads/main"), Some(&id));
}

#[test]
fn packed_refs_parser_skips_comments_and_peels_tags() {
    let branch = fixed_id(1);
    let tag_obj = fixed_id(2);
    let commit = fixed_id(3);
    let packed = format!(
        "# pack-refs with: peeled fully-peeled sorted\n{} refs/heads/topic\n{} refs/tags/tag\n^{}\n{} refs/remotes/origin/main\n{} refs/notes/commits\n",
        hex::encode(branch.bytes()),
        hex::encode(tag_obj.bytes()),
        hex::encode(commit.bytes()),
        hex::encode(commit.bytes()),
        hex::encode(commit.bytes()),
    );
    let (refs, raw_tag_oids) = packed_refs(packed.as_bytes(), ObjectFormat::Sha1).unwrap();
    assert_eq!(ref_get(&refs, b"refs/heads/topic"), Some(&branch));
    assert_eq!(ref_get(&refs, b"refs/tags/tag"), Some(&commit));
    assert_eq!(ref_get(&raw_tag_oids, b"refs/tags/tag"), Some(&tag_obj));
    assert_eq!(ref_get(&refs, b"refs/remotes/origin/main"), Some(&commit));
    assert_eq!(ref_get(&refs, b"refs/notes/commits"), None);
    assert_eq!(refs.len(), 3);
}

#[test]
fn loose_symbolic_ref_needs_fallback() {
    let scratch = init_scratch("symbolic-loose");
    commit_file(&scratch, "x", "x");
    git_ok(
        &scratch,
        &["symbolic-ref", "refs/heads/alias", "refs/heads/main"],
    );
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
    assert!(matches!(
        read_files_state(&scratch.git_dir(), cfg.object_format, case_folding(false)).unwrap(),
        FastRead::Fallback
    ));
}

#[test]
fn malformed_or_invalid_loose_refs_need_fallback() {
    for (name, file_name, content) in [
        ("bad-loose-value", "fine", "not an object id\n"),
        ("bad-loose-name", "bad..name", ""),
    ] {
        let scratch = init_scratch(name);
        let id = commit_file(&scratch, "x", "x");
        let content = if content.is_empty() {
            hex::encode(id.bytes())
        } else {
            content.to_owned()
        };
        fs::write(
            scratch.git_dir().join("refs/heads").join(file_name),
            content,
        )
        .unwrap();
        let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
        assert!(
            matches!(
                read_files_state(&scratch.git_dir(), cfg.object_format, case_folding(false))
                    .unwrap(),
                FastRead::Fallback
            ),
            "{file_name} must need the fallback"
        );
    }
}

#[test]
fn ref_name_rules_match_git_check_ref_format() {
    for name in [
        &b"refs/heads/main"[..],
        b"refs/heads/foo./bar",
        b"refs/heads/@",
        b"refs/heads/foo]bar",
        b"refs/heads/foo{bar",
        b"refs/heads/foo@bar",
        b"refs/ord/parked/main/1",
    ] {
        assert!(valid_ref_name(name), "valid: {}", escape_bytes(name));
    }
    for name in [
        &b"refs/heads/foo."[..],
        b"refs/heads/.foo/bar",
        b"refs/heads/foo/.bar",
        b"refs/heads/foo..bar",
        b"refs/heads/foo@{bar",
        b"refs/heads/foo bar",
        b"refs/heads/foo.lock/bar",
        b"refs/heads/foo//bar",
        b"refs/heads/foo\\bar",
        b"refs/heads/foo~bar",
        b"refs/heads/foo^bar",
        b"refs/heads/foo:bar",
        b"refs/heads/foo?bar",
        b"refs/heads/foo*bar",
        b"refs/heads/foo[bar",
        b"@",
        b"foo",
        b"--sort=bad/keys",
        b"-x/y",
    ] {
        assert!(!valid_ref_name(name), "invalid: {}", escape_bytes(name));
    }
}

#[test]
fn for_each_ref_parser_rejects_malformed_output() {
    let id = hex::encode(fixed_id(1).bytes());
    for (input, error) in [
        ("\n", "malformed Git ref output"),
        ("refs/heads/main\n", "malformed Git ref output"),
        (
            "refs/heads/a..b 0123456789abcdef0123456789abcdef01234567\n",
            "invalid Git ref name",
        ),
        (
            "refs/heads/main 0123456789abcdef0123456789abcdef0123456\n",
            "invalid Git object id",
        ),
        (
            "refs/heads/main 0123456789abcdef0123456789abcdef0123456z\n",
            "invalid Git object id",
        ),
    ] {
        assert!(
            matches!(
                parse_for_each_ref(input.as_bytes(), ObjectFormat::Sha1),
                Err(CliError::GitData(message)) if message == error
            ),
            "{input:?} did not reject with {error}"
        );
    }

    let sha256_id = "1".repeat(64);
    assert!(matches!(
        parse_for_each_ref(
            format!("refs/heads/main {id}\n").as_bytes(),
            ObjectFormat::Sha256,
        ),
        Err(CliError::GitData("invalid Git object id"))
    ));
    assert!(matches!(
        parse_for_each_ref(
            format!("refs/heads/main {sha256_id}\n").as_bytes(),
            ObjectFormat::Sha256,
        ),
        Ok((refs, _)) if refs.len() == 1
    ));
}

#[test]
fn for_each_ref_parser_rejects_repeated_managed_refs_only() {
    let id = hex::encode(fixed_id(1).bytes());
    let repeated = format!("refs/heads/main {id}\nrefs/heads/main {id}\n");
    assert!(matches!(
        parse_for_each_ref(repeated.as_bytes(), ObjectFormat::Sha1),
        Err(CliError::GitData("repeated Git ref output"))
    ));

    let unmanaged = format!("refs/notes/commits {id}\nrefs/notes/commits {id}\n");
    let (refs, _) = parse_for_each_ref(unmanaged.as_bytes(), ObjectFormat::Sha1).unwrap();
    assert!(refs.is_empty());
}

#[test]
fn symbolic_ref_parser_rejects_malformed_output() {
    for (input, error) in [
        ("", "malformed Git symbolic-ref output"),
        (
            "refs/heads/main\nrefs/heads/other\n",
            "malformed Git symbolic-ref output",
        ),
        ("refs/heads/a..b\n", "invalid Git HEAD ref name"),
        ("--sort=bad/keys\n", "invalid Git HEAD ref name"),
        ("-x/y\n", "invalid Git HEAD ref name"),
        ("heads/main\n", "invalid Git HEAD ref name"),
    ] {
        assert!(
            matches!(
                parse_symbolic_ref(input.as_bytes()),
                Err(CliError::GitData(message)) if message == error
            ),
            "{input:?} did not reject with {error}"
        );
    }
    assert_eq!(
        parse_symbolic_ref(b"refs/heads/main\n").unwrap(),
        b"refs/heads/main"
    );
}

#[test]
fn transaction_rejects_updates_outside_managed_refs_before_writing() {
    let scratch = init_scratch("managed-ref-guard");
    let id = commit_file(&scratch, "x", "x");
    let Some(git) = find_git(&scratch) else {
        return;
    };
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
    for name in [
        &b"refs/notes/commits"[..],
        b"HEAD",
        b"refs/remotes/origin/main",
        b"refs/heads/",
        b"refs/tags/",
        b"refs/heads/a..b",
    ] {
        let updates = [RefUpdate {
            name: name.to_vec(),
            new: Some(id.clone()),
            old: None,
        }];
        assert!(
            matches!(
                transaction(&cfg, &git, &updates, None, "guard test"),
                Err(RefError::Cli(CliError::GitData(
                    "ref update is not a Managed_Ref"
                )))
            ),
            "{} was not rejected",
            escape_bytes(name)
        );
    }

    let mixed = [
        RefUpdate {
            name: b"refs/heads/created".to_vec(),
            new: Some(id.clone()),
            old: None,
        },
        RefUpdate {
            name: b"refs/notes/commits".to_vec(),
            new: Some(id),
            old: None,
        },
    ];
    assert!(matches!(
        transaction(&cfg, &git, &mixed, None, "guard test"),
        Err(RefError::Cli(CliError::GitData(
            "ref update is not a Managed_Ref"
        )))
    ));
    assert!(!ref_exists(&scratch, "refs/heads/created"));
}

#[test]
fn transaction_detaches_an_unborn_head_without_an_old_commit() {
    let scratch = init_scratch("unborn-to-detached");
    let tree = output_text(&run_git_stdin(&scratch, &["mktree"], &[]));
    let commit = output_text(&git_ok(&scratch, &["commit-tree", &tree, "-m", "root"]));
    let id = id_from_hex(&commit);
    let Some(git) = find_git(&scratch) else {
        return;
    };
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
    transaction(
        &cfg,
        &git,
        &[],
        Some(&HeadUpdate {
            old: HeadState::Unborn(b"refs/heads/main".to_vec()),
            new: HeadState::Detached(id),
        }),
        "detach unborn",
    )
    .unwrap();

    assert!(!run_git(&scratch, &["symbolic-ref", "-q", "HEAD"])
        .status
        .success());
    assert_eq!(rev_parse(&scratch, "HEAD"), commit);
}

#[test]
fn transaction_input_is_nul_terminated_update_ref_commands() {
    let one = fixed_id(1);
    let two = fixed_id(2);
    let one_hex = hex::encode(one.bytes());
    let two_hex = hex::encode(two.bytes());
    let updates = [
        RefUpdate {
            name: b"refs/heads/update".to_vec(),
            new: Some(two.clone()),
            old: Some(one.clone()),
        },
        RefUpdate {
            name: b"refs/heads/create".to_vec(),
            new: Some(one.clone()),
            old: None,
        },
        RefUpdate {
            name: b"refs/heads/delete".to_vec(),
            new: None,
            old: Some(two.clone()),
        },
        RefUpdate {
            name: b"refs/heads/absent".to_vec(),
            new: None,
            old: None,
        },
    ];
    let expected = format!(
        "start\0option no-deref\0update refs/heads/update\0{two_hex}\0{one_hex}\0option no-deref\0create refs/heads/create\0{one_hex}\0option no-deref\0delete refs/heads/delete\0{two_hex}\0option no-deref\0verify refs/heads/absent\0\0prepare\0commit\0"
    );
    assert_eq!(transaction_input(&updates), expected.as_bytes());
}

#[test]
fn encoded_transaction_is_atomic_in_real_git() {
    let scratch = init_scratch("encoded-transaction");
    let first = commit_file(&scratch, "x", "first");
    let first_hex = hex::encode(first.bytes());
    let second = commit_file(&scratch, "x", "second");
    let second_hex = hex::encode(second.bytes());
    run_git(&scratch, &["update-ref", "refs/heads/topic", &second_hex]);
    let wrong = [
        RefUpdate {
            name: b"refs/heads/topic".to_vec(),
            new: Some(first.clone()),
            old: Some(first.clone()),
        },
        RefUpdate {
            name: b"refs/heads/created".to_vec(),
            new: Some(first.clone()),
            old: None,
        },
    ];
    let args = ["update-ref", "--stdin", "-z", "-m", "ord: encoding"];
    let failed = run_git_stdin(&scratch, &args, &transaction_input(&wrong));
    assert!(!failed.status.success(), "moved input unexpectedly applied");
    assert_eq!(rev_parse(&scratch, "refs/heads/topic"), second_hex);
    assert!(!ref_exists(&scratch, "refs/heads/created"));

    let second_id = id_from_hex(&second_hex);
    let good = [
        RefUpdate {
            name: b"refs/heads/topic".to_vec(),
            new: Some(first.clone()),
            old: Some(second_id),
        },
        RefUpdate {
            name: b"refs/heads/created".to_vec(),
            new: Some(first.clone()),
            old: None,
        },
    ];
    let applied = run_git_stdin(&scratch, &args, &transaction_input(&good));
    assert!(
        applied.status.success(),
        "encoded input failed: {applied:?}"
    );
    let stdout = String::from_utf8_lossy(&applied.stdout);
    assert_eq!(
        stdout,
        "start: ok
prepare: ok
commit: ok
"
    );
    assert_eq!(rev_parse(&scratch, "refs/heads/topic"), first_hex);
    assert_eq!(rev_parse(&scratch, "refs/heads/created"), first_hex);
}

#[test]
fn moved_ref_transaction_fails_and_changes_nothing() {
    let scratch = init_scratch("moved-transaction");
    let first = commit_file(&scratch, "x", "first");
    let first_hex = hex::encode(first.bytes());
    let second = commit_file(&scratch, "x", "second");
    let second_hex = hex::encode(second.bytes());
    git_ok(&scratch, &["update-ref", "refs/heads/topic", &second_hex]);
    let Some(git) = find_git(&scratch) else {
        return;
    };
    let first = id_from_hex(&first_hex);
    let updates = [
        RefUpdate {
            name: b"refs/heads/topic".to_vec(),
            new: Some(first.clone()),
            old: Some(first.clone()),
        },
        RefUpdate {
            name: b"refs/heads/created".to_vec(),
            new: Some(first),
            old: None,
        },
    ];
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
    let result = transaction(&cfg, &git, &updates, None, "moved test");
    assert!(
        matches!(result, Err(RefError::Moved)),
        "expected Moved, got {result:?}"
    );
    assert_eq!(rev_parse(&scratch, "refs/heads/topic"), second_hex);
    assert!(!ref_exists(&scratch, "refs/heads/created"));
}

#[test]
fn transaction_updates_refs_and_moves_head() {
    let scratch = init_scratch("head-transaction");
    let first = commit_file(&scratch, "x", "first");
    let first_hex = hex::encode(first.bytes());
    let second = commit_file(&scratch, "x", "second");
    let second_hex = hex::encode(second.bytes());
    let Some(git) = find_git(&scratch) else {
        return;
    };
    let updates = [RefUpdate {
        name: b"refs/heads/topic".to_vec(),
        new: Some(first.clone()),
        old: None,
    }];
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
    transaction(
        &cfg,
        &git,
        &updates,
        Some(&HeadUpdate {
            new: HeadState::Attached(b"refs/heads/topic".to_vec()),
            old: HeadState::Attached(b"refs/heads/main".to_vec()),
        }),
        "create topic",
    )
    .unwrap();
    assert_eq!(
        output_text(&git_ok(&scratch, &["symbolic-ref", "-q", "HEAD"])),
        "refs/heads/topic"
    );
    assert_eq!(rev_parse(&scratch, "refs/heads/topic"), first_hex);
    let reflog = output_text(&git_ok(&scratch, &["reflog", "show", "refs/heads/topic"]));
    assert!(
        reflog.contains("ord: create topic"),
        "reflog misses the ord reason: {reflog}"
    );

    transaction(
        &cfg,
        &git,
        &[],
        Some(&HeadUpdate {
            new: HeadState::Detached(second.clone()),
            old: HeadState::Attached(b"refs/heads/topic".to_vec()),
        }),
        "detach",
    )
    .unwrap();
    assert!(!run_git(&scratch, &["symbolic-ref", "-q", "HEAD"])
        .status
        .success());
    assert_eq!(rev_parse(&scratch, "HEAD"), second_hex);

    transaction(
        &cfg,
        &git,
        &[],
        Some(&HeadUpdate {
            new: HeadState::Unborn(b"refs/heads/next".to_vec()),
            old: HeadState::Detached(second.clone()),
        }),
        "unborn",
    )
    .unwrap();
    assert_eq!(
        output_text(&git_ok(&scratch, &["symbolic-ref", "-q", "HEAD"])),
        "refs/heads/next"
    );
    assert!(!run_git(&scratch, &["rev-parse", "--verify", "HEAD"])
        .status
        .success());
}

#[test]
fn reftable_repository_is_read_through_fallback() {
    if !git_version_at_least(2, 45) {
        eprintln!("skipping reftable refs test: installed git is older than 2.45");
        return;
    }
    let scratch = init_repo("reftable", &["--ref-format=reftable"]);
    let first = commit_file(&scratch, "x", "first");
    let first_hex = hex::encode(first.bytes());
    git_ok(
        &scratch,
        &["update-ref", "refs/ord/parked/main/1", &first_hex],
    );
    let Some(git) = find_git(&scratch) else {
        return;
    };
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Reftable);
    let state = read_state(&scratch.git_dir(), &cfg, &git).unwrap();
    assert_eq!(state.head, HeadState::Attached(b"refs/heads/main".to_vec()));
    assert_eq!(ref_get(&state.refs, b"refs/heads/main"), Some(&first));
    assert_eq!(
        ref_get(&state.refs, b"refs/ord/parked/main/1"),
        Some(&first)
    );
}

#[test]
fn symbolic_loose_ref_is_read_through_fallback() {
    let scratch = init_scratch("symbolic-fallback");
    let first = commit_file(&scratch, "x", "first");
    git_ok(
        &scratch,
        &["symbolic-ref", "refs/heads/alias", "refs/heads/main"],
    );
    let Some(git) = find_git(&scratch) else {
        return;
    };
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
    let state = read_state(&scratch.git_dir(), &cfg, &git).unwrap();
    assert_eq!(ref_get(&state.refs, b"refs/heads/main"), Some(&first));
    assert_eq!(ref_get(&state.refs, b"refs/heads/alias"), Some(&first));
    assert_eq!(state.head, HeadState::Attached(b"refs/heads/main".to_vec()));
}

#[test]
fn symbolic_branch_writes_never_reach_the_target() {
    let scratch = init_scratch("symbolic-writes");
    let first = commit_file(&scratch, "x", "first");
    let first_hex = hex::encode(first.bytes());
    let second = commit_file(&scratch, "x", "second");
    let second_hex = hex::encode(second.bytes());
    let args = ["update-ref", "--stdin", "-z", "-m", "ord: symbolic"];
    tag_symbolic_release(&scratch, &first_hex);

    let update = [RefUpdate {
        name: b"refs/heads/release".to_vec(),
        new: Some(second.clone()),
        old: Some(first.clone()),
    }];
    let out = run_git_stdin(&scratch, &args, &transaction_input(&update));
    assert!(out.status.success(), "update failed: {out:?}");
    assert_eq!(rev_parse(&scratch, "refs/tags/published"), first_hex);
    assert_eq!(rev_parse(&scratch, "refs/heads/release"), second_hex);
    assert_eq!(
        loose_ref_text(&scratch, "refs/heads/release").as_deref(),
        Some(format!("{second_hex}\n").as_str()),
        "the alias itself must become the plain ref"
    );

    git_ok(
        &scratch,
        &["update-ref", "-d", "--no-deref", "refs/heads/release"],
    );
    git_ok(
        &scratch,
        &["symbolic-ref", "refs/heads/release", "refs/tags/published"],
    );
    let delete = [RefUpdate {
        name: b"refs/heads/release".to_vec(),
        new: None,
        old: Some(first.clone()),
    }];
    let out = run_git_stdin(&scratch, &args, &transaction_input(&delete));
    assert!(out.status.success(), "delete failed: {out:?}");
    assert!(!ref_exists(&scratch, "refs/heads/release"));
    assert_eq!(rev_parse(&scratch, "refs/tags/published"), first_hex);

    git_ok(
        &scratch,
        &["symbolic-ref", "refs/heads/release", "refs/tags/published"],
    );
    let wrong = [RefUpdate {
        name: b"refs/heads/release".to_vec(),
        new: Some(first.clone()),
        old: Some(second.clone()),
    }];
    let create = [RefUpdate {
        name: b"refs/heads/release".to_vec(),
        new: Some(second.clone()),
        old: None,
    }];
    for (case, updates) in [("wrong old value", &wrong), ("create", &create)] {
        let out = run_git_stdin(&scratch, &args, &transaction_input(updates));
        assert!(!out.status.success(), "{case} unexpectedly applied");
        let error = CliError::Git {
            command: "update-ref".to_owned(),
            status: out.status.code(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        };
        assert!(moved_error(&error), "{case} is not Moved: {error:?}");
        assert_eq!(
            loose_ref_text(&scratch, "refs/heads/release").as_deref(),
            Some("ref: refs/tags/published\n"),
            "{case} changed the alias"
        );
        assert_eq!(rev_parse(&scratch, "refs/tags/published"), first_hex);
    }
}

#[test]
fn moved_error_classifies_directory_file_lock_conflicts() {
    let exists_err = CliError::Git {
        command: "update-ref".to_owned(),
        status: Some(128),
        stderr: "fatal: cannot lock ref 'refs/ord/parked/foo/1/1': 'refs/ord/parked/foo/1' exists; cannot create 'refs/ord/parked/foo/1/1'\n".to_owned(),
    };
    let blocking_err = CliError::Git {
        command: "update-ref".to_owned(),
        status: Some(128),
        stderr: "fatal: cannot lock ref 'refs/ord/parked/foo/1': blocking reference 'refs/ord/parked/foo/1/1'\n".to_owned(),
    };
    let reftable_exists_err = CliError::Git {
        command: "update-ref".to_owned(),
        status: Some(128),
        stderr: "fatal: prepare: 'refs/ord/parked/foo/1' exists; cannot create 'refs/ord/parked/foo/1/1'\n"
            .to_owned(),
    };
    let reftable_blocking_err = CliError::Git {
        command: "update-ref".to_owned(),
        status: Some(128),
        stderr: "fatal: prepare: blocking reference 'refs/ord/parked/foo/1/1'\n".to_owned(),
    };
    let unrelated_err = CliError::Git {
        command: "update-ref".to_owned(),
        status: Some(128),
        stderr: "fatal: cannot lock ref 'refs/ord/parked/foo/1': Unable to create '.git/refs/ord/parked/foo/1.lock': Permission denied\n"
            .to_owned(),
    };
    assert!(moved_error(&exists_err));
    assert!(moved_error(&blocking_err));
    assert!(moved_error(&reftable_exists_err));
    assert!(moved_error(&reftable_blocking_err));
    assert!(!moved_error(&unrelated_err));

    let backends: &[(&str, &[&str])] = if git_version_at_least(2, 45) {
        &[
            ("df-moved-error-files", &["--ref-format=files"]),
            ("df-moved-error-reftable", &["--ref-format=reftable"]),
        ]
    } else {
        &[("df-moved-error-files", &[])]
    };

    for (name, init_args) in backends {
        let scratch = init_repo(name, init_args);
        let first = commit_file(&scratch, "x", "first");
        let first_hex = hex::encode(first.bytes());
        git_ok(
            &scratch,
            &["update-ref", "refs/ord/parked/foo/1", &first_hex],
        );
        let args = ["update-ref", "--stdin", "-z", "-m", "ord: df conflict"];
        let child_create = [RefUpdate {
            name: b"refs/ord/parked/foo/1/1".to_vec(),
            new: Some(first.clone()),
            old: None,
        }];
        let out = run_git_stdin(&scratch, &args, &transaction_input(&child_create));
        assert!(
            !out.status.success(),
            "{name}: child D/F create unexpectedly applied"
        );
        let error = CliError::Git {
            command: "update-ref".to_owned(),
            status: out.status.code(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        };
        assert!(
            moved_error(&error),
            "{name}: child D/F error is not Moved: {error:?}"
        );

        git_ok(&scratch, &["update-ref", "-d", "refs/ord/parked/foo/1"]);
        git_ok(
            &scratch,
            &["update-ref", "refs/ord/parked/foo/1/1", &first_hex],
        );
        let parent_create = [RefUpdate {
            name: b"refs/ord/parked/foo/1".to_vec(),
            new: Some(first),
            old: None,
        }];
        let out = run_git_stdin(&scratch, &args, &transaction_input(&parent_create));
        assert!(
            !out.status.success(),
            "{name}: parent D/F create unexpectedly applied"
        );
        let error = CliError::Git {
            command: "update-ref".to_owned(),
            status: out.status.code(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        };
        assert!(
            moved_error(&error),
            "{name}: parent D/F error is not Moved: {error:?}"
        );
    }
}

#[test]
fn ref_transaction_flushes_changed_ref_and_head_directories() {
    let scratch = init_scratch("ref-flush");
    let first = commit_file(&scratch, "x", "first");
    let Some(git) = find_git(&scratch) else {
        return;
    };
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
    let update = [RefUpdate {
        name: b"refs/heads/topic".to_vec(),
        new: Some(first.clone()),
        old: None,
    }];
    let head = HeadUpdate {
        new: HeadState::Detached(first),
        old: HeadState::Attached(b"refs/heads/main".to_vec()),
    };
    pqvcs_cli_core::repo::dir_flush_log::take();

    transaction(&cfg, &git, &update, Some(&head), "flush").unwrap();

    let flushed = pqvcs_cli_core::repo::dir_flush_log::take();
    for expected in [
        scratch.git_dir(),
        scratch.git_dir().join("refs"),
        scratch.git_dir().join("refs/heads"),
    ] {
        assert!(
            flushed.contains(&expected),
            "{expected:?} was not flushed: {flushed:?}"
        );
    }
}

#[test]
fn symbolic_branch_transaction_writes_the_branch_by_name() {
    let scratch = init_scratch("symbolic-transaction");
    let first = commit_file(&scratch, "x", "first");
    let first_hex = hex::encode(first.bytes());
    let second = commit_file(&scratch, "x", "second");
    let second_hex = hex::encode(second.bytes());
    tag_symbolic_release(&scratch, &first_hex);
    let Some(git) = find_git(&scratch) else {
        return;
    };
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
    let state = read_state(&scratch.git_dir(), &cfg, &git).unwrap();
    assert_eq!(ref_get(&state.refs, b"refs/heads/release"), Some(&first));
    let update = [RefUpdate {
        name: b"refs/heads/release".to_vec(),
        new: Some(second.clone()),
        old: Some(first.clone()),
    }];
    transaction(&cfg, &git, &update, None, "update").unwrap();
    assert_eq!(rev_parse(&scratch, "refs/tags/published"), first_hex);
    assert_eq!(rev_parse(&scratch, "refs/heads/release"), second_hex);

    git_ok(
        &scratch,
        &["update-ref", "-d", "--no-deref", "refs/heads/release"],
    );
    git_ok(
        &scratch,
        &["symbolic-ref", "refs/heads/release", "refs/tags/published"],
    );
    let delete = [RefUpdate {
        name: b"refs/heads/release".to_vec(),
        new: None,
        old: Some(first),
    }];
    transaction(&cfg, &git, &delete, None, "delete").unwrap();
    assert!(!ref_exists(&scratch, "refs/heads/release"));
    assert_eq!(rev_parse(&scratch, "refs/tags/published"), first_hex);
}

#[test]
fn dangling_branch_alias_is_present_on_disk() {
    let scratch = init_scratch("dangling-present");
    let first = commit_file(&scratch, "x", "first");
    dangle_release(&scratch, &hex::encode(first.bytes()));
    fs::create_dir_all(scratch.git_dir().join("refs/heads/emptied")).unwrap();
    let git_dir = scratch.git_dir();
    assert!(files_ref_present(&git_dir, b"refs/heads/release", case_folding(false)).unwrap());
    assert!(files_ref_present(&git_dir, b"refs/heads/main", case_folding(false)).unwrap());
    assert!(!files_ref_present(&git_dir, b"refs/heads/absent", case_folding(false)).unwrap());
    assert!(!files_ref_present(&git_dir, b"refs/heads/emptied", case_folding(false)).unwrap());
    assert!(!files_ref_present(&git_dir, b"refs/heads/main/below", case_folding(false)).unwrap());
}

#[test]
fn creation_over_a_dangling_alias_is_refused_before_git_runs() {
    let scratch = init_scratch("dangling-create");
    let first = commit_file(&scratch, "x", "first");
    dangle_release(&scratch, &hex::encode(first.bytes()));
    let args = ["update-ref", "--stdin", "-z", "-m", "ord: dangling"];
    let create = [RefUpdate {
        name: b"refs/heads/release".to_vec(),
        new: Some(first.clone()),
        old: None,
    }];
    let verify = [RefUpdate {
        name: b"refs/heads/release".to_vec(),
        new: None,
        old: None,
    }];
    let present = |name: &[u8]| files_ref_present(&scratch.git_dir(), name, case_folding(false));
    for updates in [&create, &verify] {
        assert!(!expected_absence_holds(updates, present).unwrap());
    }
    let other = [RefUpdate {
        name: b"refs/heads/other".to_vec(),
        new: Some(first.clone()),
        old: None,
    }];
    assert!(expected_absence_holds(&other, present).unwrap());

    // Without the check, Git before 2.52 replaces the alias and Git 2.52
    // reports the dangling symref, which is `Moved`.
    let out = run_git_stdin(&scratch, &args, &transaction_input(&create));
    if git_version_at_least(2, 52) {
        assert!(!out.status.success(), "create over the alias applied");
        let error = CliError::Git {
            command: "update-ref".to_owned(),
            status: out.status.code(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        };
        assert!(moved_error(&error), "not Moved: {error:?}");
        assert_eq!(
            loose_ref_text(&scratch, "refs/heads/release").as_deref(),
            Some(
                "ref: refs/tags/published
"
            )
        );
    } else {
        assert!(out.status.success(), "unchecked create failed: {out:?}");
        assert_eq!(
            loose_ref_text(&scratch, "refs/heads/release").as_deref(),
            Some(
                format!(
                    "{}
",
                    hex::encode(first.bytes())
                )
                .as_str()
            ),
            "Git older than 2.52 no longer replaces a dangling alias"
        );
    }
}
