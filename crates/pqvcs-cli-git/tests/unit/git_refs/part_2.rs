#[cfg(unix)]
use super::make_fifo;
use super::{
    case_folding, commit_file, dangle_release, escape_bytes, files_state, find_git, fixed_id, fs,
    git_ok, git_version_at_least, head_link_matches, head_ref_exists, init_repo, init_scratch,
    loose_ref_text, output_text, parse_git_id, parse_head_file, read_files_head_link,
    read_files_state, read_files_state_with_limits, read_files_state_with_mapping, read_head_link,
    read_state, read_state_fallback, ref_exists, ref_get, rev_parse, test_config, transaction,
    CliError, FastRead, HeadLink, HeadState, HeadUpdate, LooseRefBudget, Mapping, ObjectFormat,
    RefError, RefStorage, RefUpdate, MAX_LOOSE_REF_DEPTH, MAX_PACKED_REFS_BYTES,
    MAX_REF_FILE_BYTES,
};

#[test]
fn dangling_alias_transaction_is_moved_and_changes_nothing() {
    let scratch = init_scratch("dangling-transaction");
    let first = commit_file(&scratch, "x", "first");
    dangle_release(&scratch, &hex::encode(first.bytes()));
    let Some(git) = find_git(&scratch) else {
        return;
    };
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
    let state = read_state(&scratch.git_dir(), &cfg, &git).unwrap();
    assert_eq!(ref_get(&state.refs, b"refs/heads/release"), None);
    let updates = [
        RefUpdate {
            name: b"refs/heads/topic".to_vec(),
            new: Some(first.clone()),
            old: None,
        },
        RefUpdate {
            name: b"refs/heads/release".to_vec(),
            new: Some(first),
            old: None,
        },
    ];
    let result = transaction(&cfg, &git, &updates, None, "dangling");
    assert!(
        matches!(result, Err(RefError::Moved)),
        "expected Moved, got {result:?}"
    );
    assert!(!ref_exists(&scratch, "refs/heads/topic"));
    assert_eq!(
        loose_ref_text(&scratch, "refs/heads/release").as_deref(),
        Some(
            "ref: refs/tags/published
"
        )
    );
}

#[test]
fn reftable_dangling_alias_transaction_is_moved() {
    if !git_version_at_least(2, 45) {
        eprintln!("skipping reftable refs test: installed git is older than 2.45");
        return;
    }
    let scratch = init_repo("reftable-dangling", &["--ref-format=reftable"]);
    let first = commit_file(&scratch, "x", "first");
    dangle_release(&scratch, &hex::encode(first.bytes()));
    let Some(git) = find_git(&scratch) else {
        return;
    };
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Reftable);
    let updates = [RefUpdate {
        name: b"refs/heads/release".to_vec(),
        new: Some(first),
        old: None,
    }];
    let result = transaction(&cfg, &git, &updates, None, "dangling");
    assert!(
        matches!(result, Err(RefError::Moved)),
        "expected Moved, got {result:?}"
    );
    assert_eq!(
        output_text(&git_ok(
            &scratch,
            &["symbolic-ref", "--no-recurse", "refs/heads/release"]
        )),
        "refs/tags/published"
    );
}

#[test]
fn head_file_parsing_follows_git() {
    let id = fixed_id(7);
    let hex = hex::encode(id.bytes());
    for (data, expected) in [
        (
            &b"ref: refs/heads/main\n"[..],
            HeadLink::Symbolic(b"refs/heads/main".to_vec()),
        ),
        (
            b"ref:refs/heads/main",
            HeadLink::Symbolic(b"refs/heads/main".to_vec()),
        ),
        (
            b"ref: refs/heads/main\r\n",
            HeadLink::Symbolic(b"refs/heads/main".to_vec()),
        ),
    ] {
        assert_eq!(parse_head_file(data).unwrap(), expected);
    }
    assert_eq!(
        parse_head_file(format!("{hex}\n").as_bytes()).unwrap(),
        HeadLink::Detached(id)
    );
    for bad in [
        &b""[..],
        b"ref: refs/heads/a..b\n",
        b"ref: --sort=bad/keys\n",
        b"ref: -x/y\n",
        b"ref: heads/main\n",
        b"not an id\n",
        b"ref:\n",
    ] {
        assert!(parse_head_file(bad).is_err(), "{}", escape_bytes(bad));
    }
}

#[test]
fn head_on_a_branch_alias_is_read_one_level() {
    let scratch = init_scratch("head-alias");
    let first = commit_file(&scratch, "x", "first");
    git_ok(&scratch, &["branch", "-m", "main", "trunk"]);
    git_ok(
        &scratch,
        &["symbolic-ref", "refs/heads/main", "refs/heads/trunk"],
    );
    git_ok(&scratch, &["symbolic-ref", "HEAD", "refs/heads/main"]);
    assert_eq!(
        read_files_head_link(&scratch.git_dir()).unwrap(),
        HeadLink::Symbolic(b"refs/heads/main".to_vec())
    );
    let Some(git) = find_git(&scratch) else {
        return;
    };
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
    let state = read_state(&scratch.git_dir(), &cfg, &git).unwrap();
    assert_eq!(state.head, HeadState::Attached(b"refs/heads/main".to_vec()));
    assert_eq!(ref_get(&state.refs, b"refs/heads/main"), Some(&first));
}

#[test]
fn attaching_head_to_a_branch_alias_succeeds() {
    let scratch = init_scratch("attach-alias");
    let first = commit_file(&scratch, "x", "first");
    git_ok(&scratch, &["branch", "-m", "main", "trunk"]);
    git_ok(
        &scratch,
        &["symbolic-ref", "refs/heads/main", "refs/heads/trunk"],
    );
    git_ok(&scratch, &["checkout", "-q", "--detach"]);
    let Some(git) = find_git(&scratch) else {
        return;
    };
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
    let head = HeadUpdate {
        new: HeadState::Attached(b"refs/heads/main".to_vec()),
        old: HeadState::Detached(first),
    };
    transaction(&cfg, &git, &[], Some(&head), "attach").unwrap();
    assert_eq!(
        read_files_head_link(&scratch.git_dir()).unwrap(),
        HeadLink::Symbolic(b"refs/heads/main".to_vec())
    );
}

#[test]
fn reftable_head_on_a_branch_alias_is_read_one_level() {
    if !git_version_at_least(2, 45) {
        eprintln!("skipping reftable HEAD test: installed git is older than 2.45");
        return;
    }
    let scratch = init_repo("reftable-alias", &["--ref-format=reftable"]);
    commit_file(&scratch, "x", "first");
    git_ok(&scratch, &["branch", "-m", "main", "trunk"]);
    git_ok(
        &scratch,
        &["symbolic-ref", "refs/heads/main", "refs/heads/trunk"],
    );
    git_ok(&scratch, &["symbolic-ref", "HEAD", "refs/heads/main"]);
    let Some(git) = find_git(&scratch) else {
        return;
    };
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Reftable);
    assert_eq!(
        read_head_link(&scratch.git_dir(), &cfg, &git).unwrap(),
        HeadLink::Symbolic(b"refs/heads/main".to_vec())
    );
}

#[test]
fn head_only_change_after_the_read_is_moved() {
    let scratch = init_scratch("head-only-change");
    let first = commit_file(&scratch, "x", "first");
    let second = commit_file(&scratch, "x", "second");
    let second_hex = hex::encode(second.bytes());
    git_ok(&scratch, &["branch", "topic"]);
    for (case, checkout) in [
        ("detached", &["checkout", "-q", "--detach", "HEAD~1"][..]),
        ("attached", &["checkout", "-q", "topic"][..]),
    ] {
        git_ok(&scratch, &["checkout", "-q", "--detach", &second_hex]);
        let observed = files_state(&scratch).head;
        assert_eq!(observed, HeadState::Detached(second.clone()));
        git_ok(&scratch, checkout);
        let link = read_files_head_link(&scratch.git_dir()).unwrap();
        assert!(
            !head_link_matches(&link, &observed, case_folding(false)),
            "{case}: a HEAD-only change must not match the observed HEAD"
        );
        let Some(git) = find_git(&scratch) else {
            continue;
        };
        let after_checkout = link;
        let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
        let updates = [RefUpdate {
            name: b"refs/heads/created".to_vec(),
            new: Some(first.clone()),
            old: None,
        }];
        let head = HeadUpdate {
            new: HeadState::Detached(first.clone()),
            old: observed,
        };
        let result = transaction(&cfg, &git, &updates, Some(&head), "head-only change");
        assert!(
            matches!(result, Err(RefError::Moved)),
            "{case}: expected Moved, got {result:?}"
        );
        assert!(!ref_exists(&scratch, "refs/heads/created"));
        assert_eq!(
            read_files_head_link(&scratch.git_dir()).unwrap(),
            after_checkout,
            "{case}: the intervening checkout was overwritten"
        );
    }
}

#[test]
fn head_ref_exists_treats_option_like_names_safely() {
    let scratch = init_scratch("head-ref-exists-options");
    commit_file(&scratch, "x", "first");
    let Some(git) = find_git(&scratch) else {
        return;
    };
    assert!(head_ref_exists(&git, b"refs/heads/main").unwrap());
    assert!(!head_ref_exists(&git, b"--sort=bad/keys").unwrap());
    assert!(!head_ref_exists(&git, b"-x/y").unwrap());
}

#[test]
fn transaction_rejects_invalid_symbolic_head_targets_before_writing() {
    let scratch = init_scratch("invalid-head-target");
    let first = commit_file(&scratch, "x", "first");
    let Some(git) = find_git(&scratch) else {
        return;
    };
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
    for bad in [&b"--sort=bad/keys"[..], b"-x/y", b"heads/main"] {
        for target in [
            HeadState::Attached(bad.to_vec()),
            HeadState::Unborn(bad.to_vec()),
        ] {
            let head = HeadUpdate {
                new: target,
                old: HeadState::Attached(b"refs/heads/main".to_vec()),
            };
            let result = transaction(&cfg, &git, &[], Some(&head), "invalid head");
            assert!(
                matches!(
                    result,
                    Err(RefError::Cli(CliError::GitData(
                        "invalid Git HEAD ref name"
                    )))
                ),
                "{}: unexpected result {result:?}",
                escape_bytes(bad)
            );
        }
    }
    assert_eq!(
        read_files_head_link(&scratch.git_dir()).unwrap(),
        HeadLink::Symbolic(b"refs/heads/main".to_vec())
    );
    assert_eq!(rev_parse(&scratch, "HEAD"), hex::encode(first.bytes()));
}

#[test]
fn reftable_leading_hyphen_symbolic_head_is_rejected() {
    if !git_version_at_least(2, 45) {
        eprintln!("skipping reftable HEAD test: installed git is older than 2.45");
        return;
    }
    let scratch = init_repo("reftable-leading-hyphen", &["--ref-format=reftable"]);
    commit_file(&scratch, "x", "first");

    let reftable_dir = scratch.git_dir().join("reftable");
    let old_target = b"refs/heads/main";
    let new_target = b"--sort=bad/keys";
    assert_eq!(old_target.len(), new_target.len());
    let mut patched = false;
    for entry in fs::read_dir(&reftable_dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("ref") {
            continue;
        }
        let mut data = fs::read(&path).unwrap();
        if let Some(pos) = data.windows(old_target.len()).position(|w| w == old_target) {
            data[pos..pos + old_target.len()].copy_from_slice(new_target);
            fs::write(&path, &data).unwrap();
            patched = true;
            break;
        }
    }
    assert!(patched, "failed to locate refs/heads/main in reftable");

    let Some(git) = find_git(&scratch) else {
        return;
    };
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Reftable);
    let result = read_state(&scratch.git_dir(), &cfg, &git);
    assert!(
        matches!(result, Err(CliError::GitData("invalid Git HEAD ref name"))),
        "expected invalid Git HEAD ref name, got {result:?}"
    );
}

#[cfg(unix)]
#[test]
fn fifo_packed_refs_fails_closed_without_blocking() {
    let scratch = init_scratch("fifo-packed-refs");
    commit_file(&scratch, "x", "first");
    let packed_path = scratch.git_dir().join("packed-refs");
    let _ = fs::remove_file(&packed_path);
    make_fifo(&packed_path);

    let fast = read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, case_folding(false));
    assert!(
        matches!(
            fast,
            Err(CliError::GitData("Git packed-refs is not a regular file"))
        ),
        "expected non-regular packed-refs error, got {fast:?}"
    );

    let Some(git) = find_git(&scratch) else {
        return;
    };
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
    let state = read_state(&scratch.git_dir(), &cfg, &git);
    assert!(
        matches!(
            state,
            Err(CliError::GitData("Git packed-refs is not a regular file"))
        ),
        "read_state must not fall back to git on FIFO packed-refs, got {state:?}"
    );
}

#[cfg(unix)]
#[test]
fn fifo_head_fails_closed_without_blocking() {
    let scratch = init_scratch("fifo-head");
    commit_file(&scratch, "x", "first");
    let head_path = scratch.git_dir().join("HEAD");
    fs::remove_file(&head_path).unwrap();
    make_fifo(&head_path);

    let fast = read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, case_folding(false));
    assert!(
        matches!(
            fast,
            Err(CliError::GitData("Git HEAD is not a regular file"))
        ),
        "expected non-regular HEAD error from read_files_state, got {fast:?}"
    );

    let link = read_files_head_link(&scratch.git_dir());
    assert!(
        matches!(
            link,
            Err(CliError::GitData("Git HEAD is not a regular file"))
        ),
        "expected non-regular HEAD error from read_files_head_link, got {link:?}"
    );
}

#[cfg(unix)]
#[test]
fn fifo_loose_ref_fails_closed_without_blocking() {
    let scratch = init_scratch("fifo-loose-ref");
    commit_file(&scratch, "x", "first");
    let fifo_ref = scratch.git_dir().join("refs/heads/fifo-branch");
    make_fifo(&fifo_ref);

    let fast = read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, case_folding(false));
    assert!(
        matches!(
            fast,
            Err(CliError::GitData("Git loose ref is not a regular file"))
        ),
        "expected non-regular loose ref error, got {fast:?}"
    );
}

#[cfg(unix)]
#[test]
fn symlinked_ref_files_fail_closed_without_following() {
    use std::os::unix::fs::symlink;

    let scratch = init_scratch("symlink-refs");
    let id = commit_file(&scratch, "x", "first");
    let target = scratch.root.join("outside-target");
    fs::write(&target, format!("{}\n", hex::encode(id.bytes()))).unwrap();

    // Symlinked loose ref file
    let loose_sym = scratch.git_dir().join("refs/heads/sym-branch");
    symlink(&target, &loose_sym).unwrap();
    let loose_res = read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, case_folding(false));
    assert!(
        matches!(
            loose_res,
            Err(CliError::GitData("Git loose ref is not a regular file"))
        ),
        "expected symlinked loose ref rejection, got {loose_res:?}"
    );
    fs::remove_file(&loose_sym).unwrap();

    // Symlinked packed-refs
    let packed_sym = scratch.git_dir().join("packed-refs");
    symlink(&target, &packed_sym).unwrap();
    let packed_res = read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, case_folding(false));
    assert!(
        matches!(
            packed_res,
            Err(CliError::GitData("Git packed-refs is not a regular file"))
        ),
        "expected symlinked packed-refs rejection, got {packed_res:?}"
    );
    fs::remove_file(&packed_sym).unwrap();

    // Symlinked HEAD
    let head_path = scratch.git_dir().join("HEAD");
    fs::remove_file(&head_path).unwrap();
    symlink(&target, &head_path).unwrap();
    let head_state_res =
        read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, case_folding(false));
    assert!(
        matches!(
            head_state_res,
            Err(CliError::GitData("Git HEAD is not a regular file"))
        ),
        "expected symlinked HEAD rejection in read_files_state, got {head_state_res:?}"
    );
    let head_link_res = read_files_head_link(&scratch.git_dir());
    assert!(
        matches!(
            head_link_res,
            Err(CliError::GitData("Git HEAD is not a regular file"))
        ),
        "expected symlinked HEAD rejection in read_files_head_link, got {head_link_res:?}"
    );
}

#[test]
fn oversized_loose_ref_and_head_fail_closed() {
    let scratch = init_scratch("oversized-ref");
    commit_file(&scratch, "x", "first");
    let oversized = vec![b'a'; (MAX_REF_FILE_BYTES as usize) + 1];

    let loose_path = scratch.git_dir().join("refs/heads/huge");
    fs::write(&loose_path, &oversized).unwrap();
    let loose_res = read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, case_folding(false));
    assert!(
        matches!(
            loose_res,
            Err(CliError::GitData("Git loose ref exceeds size limit"))
        ),
        "expected oversized loose ref error, got {loose_res:?}"
    );
    fs::remove_file(&loose_path).unwrap();

    let head_path = scratch.git_dir().join("HEAD");
    fs::write(&head_path, &oversized).unwrap();
    let head_state_res =
        read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, case_folding(false));
    assert!(
        matches!(
            head_state_res,
            Err(CliError::GitData("Git HEAD exceeds size limit"))
        ),
        "expected oversized HEAD error in read_files_state, got {head_state_res:?}"
    );
    let head_link_res = read_files_head_link(&scratch.git_dir());
    assert!(
        matches!(
            head_link_res,
            Err(CliError::GitData("Git HEAD exceeds size limit"))
        ),
        "expected oversized HEAD error in read_files_head_link, got {head_link_res:?}"
    );
}

#[test]
fn oversized_packed_refs_falls_back_cleanly() {
    let scratch = init_scratch("oversized-packed-refs");
    commit_file(&scratch, "x", "first");
    git_ok(&scratch, &["pack-refs", "--all"]);
    let packed_len = fs::metadata(scratch.git_dir().join("packed-refs"))
        .unwrap()
        .len();
    assert!(packed_len > 16);

    let mut budget = LooseRefBudget::default();
    let res = read_files_state_with_limits(
        &scratch.git_dir(),
        &scratch.git_dir(),
        ObjectFormat::Sha1,
        case_folding(false),
        packed_len - 1,
        None,
        None,
        &mut budget,
    )
    .unwrap();
    assert!(
        matches!(res, FastRead::Fallback),
        "oversized packed-refs must fall back cleanly, got {res:?}"
    );
}

#[test]
fn deeply_nested_loose_ref_dirs_fall_back_without_recursion() {
    let scratch = init_scratch("deep-loose-dirs");
    let id = commit_file(&scratch, "x", "first");
    let mut dir = scratch.git_dir().join("refs/heads");
    for _ in 0..=MAX_LOOSE_REF_DEPTH {
        dir.push("a");
    }
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("leaf"), format!("{}\n", hex::encode(id.bytes()))).unwrap();

    let res =
        read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, case_folding(false)).unwrap();
    assert!(
        matches!(res, FastRead::Fallback),
        "deeply nested loose ref directories must fall back, got {res:?}"
    );
}

#[test]
fn loose_ref_entry_budget_exhaustion_falls_back() {
    let scratch = init_scratch("loose-entry-budget");
    let id = commit_file(&scratch, "x", "first");
    let hex = format!("{}\n", hex::encode(id.bytes()));
    for i in 0..5 {
        fs::write(scratch.git_dir().join(format!("refs/heads/b{i}")), &hex).unwrap();
    }

    let mut tight_budget = LooseRefBudget {
        max_depth: MAX_LOOSE_REF_DEPTH,
        remaining_entries: 3,
    };
    let res = read_files_state_with_limits(
        &scratch.git_dir(),
        &scratch.git_dir(),
        ObjectFormat::Sha1,
        case_folding(false),
        MAX_PACKED_REFS_BYTES,
        None,
        None,
        &mut tight_budget,
    )
    .unwrap();
    assert!(
        matches!(res, FastRead::Fallback),
        "exhausted loose ref entry budget must fall back, got {res:?}"
    );
}

#[test]
fn loose_lightweight_tags_flat_and_nested_use_fast_path() {
    let scratch = init_scratch("loose-tags-fast");
    let long_msg = format!(
        "first commit with enough repeated and varied text to trigger dynamic huffman compression\n\n{}",
        "the quick brown fox jumps over the lazy dog; ".repeat(16)
    );
    let first = commit_file(&scratch, "a", &long_msg);
    let second = commit_file(&scratch, "b", "short");
    let third = commit_file(&scratch, "c", "tip");
    let first_hex = hex::encode(first.bytes());
    let second_hex = hex::encode(second.bytes());
    let third_hex = hex::encode(third.bytes());

    // Also write a stored-zlib commit via LooseWriter (as `ord` does on export).
    let stored_body = format!(
        "tree {}\nauthor Test <test@example.invalid> 1700000000 +0000\ncommitter Test <test@example.invalid> 1700000000 +0000\n\nstored commit\n",
        output_text(&git_ok(&scratch, &["rev-parse", "HEAD^{tree}"]))
    );
    let writer = pqvcs_cli_git::git::objects::LooseWriter::new(
        scratch.git_dir().join("objects"),
        ObjectFormat::Sha1,
    );
    let stored = writer
        .write(
            pqvcs_kernel::git::GitObjectType::Commit,
            stored_body.as_bytes(),
        )
        .unwrap();
    writer.flush().unwrap();
    let stored_hex = hex::encode(stored.bytes());

    git_ok(&scratch, &["tag", "v1.0", &first_hex]);
    git_ok(&scratch, &["tag", "release/v2.0", &second_hex]);
    git_ok(&scratch, &["tag", "team/sub/tip", &third_hex]);
    git_ok(&scratch, &["tag", "exported/v3.0", &stored_hex]);

    let fast = files_state(&scratch);
    assert_eq!(ref_get(&fast.refs, b"refs/tags/v1.0"), Some(&first));
    assert_eq!(
        ref_get(&fast.refs, b"refs/tags/release/v2.0"),
        Some(&second)
    );
    assert_eq!(ref_get(&fast.refs, b"refs/tags/team/sub/tip"), Some(&third));
    assert_eq!(
        ref_get(&fast.refs, b"refs/tags/exported/v3.0"),
        Some(&stored)
    );
    assert!(fast.raw_tag_oids.is_empty());

    let Some(git) = find_git(&scratch) else {
        return;
    };
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
    let fallback = read_state_fallback(&scratch.git_dir(), &cfg, &git).unwrap();
    assert_eq!(fast.head, fallback.head);
    assert_eq!(fast.refs, fallback.refs);
    assert_eq!(fast.raw_tag_oids, fallback.raw_tag_oids);
}

#[test]
fn loose_lightweight_tag_to_packed_commit_uses_mapping_or_falls_back() {
    let scratch = init_scratch("loose-tag-packed-commit");
    let first = commit_file(&scratch, "a", "first");
    let _second = commit_file(&scratch, "b", "second");
    let first_hex = hex::encode(first.bytes());

    // Pack all objects so `first` is no longer a loose object and not a branch tip.
    git_ok(&scratch, &["repack", "-a", "-d", "-q"]);
    let loose_obj = scratch
        .git_dir()
        .join("objects")
        .join(&first_hex[..2])
        .join(&first_hex[2..]);
    assert!(
        !loose_obj.exists(),
        "expected packed commit without loose copy"
    );

    git_ok(&scratch, &["tag", "v1.0", &first_hex]);

    // Without Mapping, an unmapped packed commit stays on the fast path via PackStore.
    let without_mapping = read_files_state_with_mapping(
        &scratch.git_dir(),
        &scratch.git_dir(),
        ObjectFormat::Sha1,
        case_folding(false),
        None,
        None,
    )
    .unwrap();
    let FastRead::State(without_mapping_state) = without_mapping else {
        panic!("unmapped packed commit must stay on fast path, got {without_mapping:?}");
    };
    assert_eq!(
        ref_get(&without_mapping_state.refs, b"refs/tags/v1.0"),
        Some(&first)
    );
    assert!(without_mapping_state.raw_tag_oids.is_empty());

    // With Mapping knowing `first`, the fast path succeeds without object I/O.
    let mut mapping = Mapping::empty();
    let rev =
        pqvcs_kernel::hash::ObjectId::of_encoded(pqvcs_kernel::hash::HashAlgorithm::Sha384, b"rev");
    let record_id =
        pqvcs_kernel::hash::ObjectId::of_encoded(pqvcs_kernel::hash::HashAlgorithm::Sha384, b"rec");
    let commit_rec = pqvcs_kernel::git::GitCommitRecord::new(
        first.clone(),
        b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor A <a@b> 0 +0000\ncommitter A <a@b> 0 +0000\n\nfirst\n".to_vec(),
        rev,
        pqvcs_kernel::git::Origin::Observed,
        vec![],
    )
    .unwrap();
    mapping.add_commit(&record_id, &commit_rec);

    let with_mapping = read_files_state_with_mapping(
        &scratch.git_dir(),
        &scratch.git_dir(),
        ObjectFormat::Sha1,
        case_folding(false),
        Some(&mapping),
        None,
    )
    .unwrap();
    let FastRead::State(state) = with_mapping else {
        panic!("expected FastRead::State when packed commit is in Mapping");
    };
    assert_eq!(ref_get(&state.refs, b"refs/tags/v1.0"), Some(&first));
    assert!(state.raw_tag_oids.is_empty());
}

#[test]
fn loose_lightweight_tag_overrides_packed_annotated_tag_and_clears_raw_tag_oids() {
    let scratch = init_scratch("loose-overrides-packed-annotated");
    let first = commit_file(&scratch, "a", "first");
    let second = commit_file(&scratch, "b", "second");
    let first_hex = hex::encode(first.bytes());
    let second_hex = hex::encode(second.bytes());

    git_ok(
        &scratch,
        &["tag", "-a", "v1.0", "-m", "annotated release", &first_hex],
    );
    git_ok(&scratch, &["pack-refs", "--all"]);
    assert!(
        !scratch.git_dir().join("refs/tags/v1.0").exists(),
        "expected v1.0 to be packed"
    );
    let packed_state = files_state(&scratch);
    assert_eq!(ref_get(&packed_state.refs, b"refs/tags/v1.0"), Some(&first));
    assert!(packed_state
        .raw_tag_oids
        .contains_key(b"refs/tags/v1.0".as_slice()));

    // Overwrite with a loose lightweight tag pointing to `second`.
    git_ok(&scratch, &["tag", "-f", "v1.0", &second_hex]);
    assert!(scratch.git_dir().join("refs/tags/v1.0").is_file());

    let fast = files_state(&scratch);
    assert_eq!(ref_get(&fast.refs, b"refs/tags/v1.0"), Some(&second));
    assert_eq!(
        ref_get(&fast.raw_tag_oids, b"refs/tags/v1.0"),
        None,
        "stale packed annotated tag OID must be cleared"
    );
    assert_eq!(fast.raw_ref_oid(b"refs/tags/v1.0"), Some(&second));

    let Some(git) = find_git(&scratch) else {
        return;
    };
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
    let fallback = read_state_fallback(&scratch.git_dir(), &cfg, &git).unwrap();
    assert_eq!(fast.head, fallback.head);
    assert_eq!(fast.refs, fallback.refs);
    assert_eq!(fast.raw_tag_oids, fallback.raw_tag_oids);
}

#[test]
fn loose_annotated_non_commit_and_symbolic_tags_fall_back() {
    // 1. Loose annotated tag targeting a commit stays on the fast path.
    {
        let scratch = init_scratch("loose-annotated-tag");
        let head = commit_file(&scratch, "a", "first");
        git_ok(&scratch, &["tag", "-a", "v1.0", "-m", "annotated"]);
        let tag_oid = parse_git_id(
            ObjectFormat::Sha1,
            output_text(&git_ok(&scratch, &["rev-parse", "refs/tags/v1.0"])).as_bytes(),
        )
        .unwrap();
        let res =
            read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, case_folding(false)).unwrap();
        let FastRead::State(fast) = res else {
            panic!("commit-targeting loose annotated tag must stay on fast path, got {res:?}");
        };
        assert_eq!(ref_get(&fast.refs, b"refs/tags/v1.0"), Some(&head));
        assert_eq!(
            ref_get(&fast.raw_tag_oids, b"refs/tags/v1.0"),
            Some(&tag_oid)
        );
        assert_eq!(fast.raw_ref_oid(b"refs/tags/v1.0"), Some(&tag_oid));

        if let Some(git) = find_git(&scratch) {
            let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
            let fallback = read_state_fallback(&scratch.git_dir(), &cfg, &git).unwrap();
            assert_eq!(fast.head, fallback.head);
            assert_eq!(fast.refs, fallback.refs);
            assert_eq!(fast.raw_tag_oids, fallback.raw_tag_oids);
        }
    }

    // 2. Loose tag pointing to a blob
    {
        let scratch = init_scratch("loose-blob-tag");
        commit_file(&scratch, "a", "first");
        let blob_hex = output_text(&git_ok(&scratch, &["rev-parse", "HEAD:a"]));
        git_ok(&scratch, &["tag", "blob-tag", &blob_hex]);
        let res =
            read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, case_folding(false)).unwrap();
        assert!(
            matches!(res, FastRead::Fallback),
            "loose blob tag must fall back, got {res:?}"
        );
    }

    // 3. Loose tag pointing to a tree
    {
        let scratch = init_scratch("loose-tree-tag");
        commit_file(&scratch, "a", "first");
        let tree_hex = output_text(&git_ok(&scratch, &["rev-parse", "HEAD^{tree}"]));
        git_ok(&scratch, &["tag", "tree-tag", &tree_hex]);
        let res =
            read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, case_folding(false)).unwrap();
        assert!(
            matches!(res, FastRead::Fallback),
            "loose tree tag must fall back, got {res:?}"
        );
    }

    // 4. Symbolic loose tag
    {
        let scratch = init_scratch("loose-symbolic-tag");
        commit_file(&scratch, "a", "first");
        git_ok(
            &scratch,
            &["symbolic-ref", "refs/tags/sym-tag", "refs/heads/main"],
        );
        let res =
            read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, case_folding(false)).unwrap();
        assert!(
            matches!(res, FastRead::Fallback),
            "symbolic loose tag must fall back, got {res:?}"
        );
    }
}

#[test]
fn packed_annotated_blob_tag_falls_back_and_does_not_poison_known_commits() {
    let scratch = init_scratch("packed-annotated-blob-tag");
    let head = commit_file(&scratch, "a", "first");
    let blob_hex = output_text(&git_ok(&scratch, &["rev-parse", "HEAD:a"]));
    git_ok(
        &scratch,
        &["tag", "-a", "blob-ann", "-m", "annotated blob", &blob_hex],
    );
    git_ok(&scratch, &["pack-refs", "--all"]);
    assert!(
        !scratch.git_dir().join("refs/tags/blob-ann").exists(),
        "expected blob-ann to be packed"
    );

    let res =
        read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, case_folding(false)).unwrap();
    assert!(
        matches!(res, FastRead::Fallback),
        "packed annotated blob tag must fall back, got {res:?}"
    );

    // A loose lightweight tag targeting the same blob must also fall back
    // (the packed annotated blob tag must not seed `known_commits`).
    git_ok(&scratch, &["tag", "blob-loose", &blob_hex]);
    let res_with_loose =
        read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, case_folding(false)).unwrap();
    assert!(
        matches!(res_with_loose, FastRead::Fallback),
        "loose blob tag alongside packed annotated blob tag must fall back, got {res_with_loose:?}"
    );

    // Fallback via `read_state` skips both non-commit tags cleanly.
    let Some(git) = find_git(&scratch) else {
        return;
    };
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
    let state = read_state(&scratch.git_dir(), &cfg, &git).unwrap();
    assert_eq!(ref_get(&state.refs, b"refs/heads/main"), Some(&head));
    assert_eq!(ref_get(&state.refs, b"refs/tags/blob-ann"), None);
    assert_eq!(ref_get(&state.refs, b"refs/tags/blob-loose"), None);
}

#[test]
fn packed_lightweight_tree_tag_falls_back() {
    let scratch = init_scratch("packed-lightweight-tree-tag");
    let head = commit_file(&scratch, "a", "first");
    let tree_hex = output_text(&git_ok(&scratch, &["rev-parse", "HEAD^{tree}"]));
    git_ok(&scratch, &["tag", "tree-tag", &tree_hex]);
    git_ok(&scratch, &["pack-refs", "--all"]);
    assert!(
        !scratch.git_dir().join("refs/tags/tree-tag").exists(),
        "expected tree-tag to be packed"
    );

    let res =
        read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, case_folding(false)).unwrap();
    assert!(
        matches!(res, FastRead::Fallback),
        "packed lightweight tree tag must fall back, got {res:?}"
    );

    let Some(git) = find_git(&scratch) else {
        return;
    };
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
    let state = read_state(&scratch.git_dir(), &cfg, &git).unwrap();
    assert_eq!(ref_get(&state.refs, b"refs/heads/main"), Some(&head));
    assert_eq!(ref_get(&state.refs, b"refs/tags/tree-tag"), None);
}

#[test]
fn packed_non_commit_tag_falls_back_when_refs_tags_dir_is_absent() {
    let scratch = init_scratch("packed-non-commit-no-tags-dir");
    commit_file(&scratch, "a", "first");
    let blob_hex = output_text(&git_ok(&scratch, &["rev-parse", "HEAD:a"]));
    git_ok(
        &scratch,
        &["tag", "-a", "blob-tag", "-m", "blob", &blob_hex],
    );
    git_ok(&scratch, &["pack-refs", "--all"]);

    let tags_dir = scratch.git_dir().join("refs/tags");
    if tags_dir.exists() {
        fs::remove_dir_all(&tags_dir).unwrap();
    }
    assert!(
        !tags_dir.exists(),
        "expected refs/tags directory to be absent"
    );

    let res =
        read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, case_folding(false)).unwrap();
    assert!(
        matches!(res, FastRead::Fallback),
        "packed non-commit tag must fall back even when refs/tags is absent, got {res:?}"
    );
}
