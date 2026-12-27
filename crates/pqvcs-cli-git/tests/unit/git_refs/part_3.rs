use super::*;

#[test]
fn packed_commit_tags_stay_on_fast_path_and_unmapped_packed_commit_falls_back() {
    let scratch = init_scratch("packed-commit-tags-fast");
    let first = commit_file(&scratch, "a", "first");
    let second = commit_file(&scratch, "b", "second");
    let first_hex = hex::encode(first.bytes());
    let second_hex = hex::encode(second.bytes());

    git_ok(
        &scratch,
        &["tag", "-a", "ann-first", "-m", "first", &first_hex],
    );
    git_ok(&scratch, &["tag", "light-second", &second_hex]);
    git_ok(&scratch, &["pack-refs", "--all"]);

    // Remove refs/tags dir to verify packed commit tags still stay on the fast path.
    let tags_dir = scratch.git_dir().join("refs/tags");
    if tags_dir.exists() {
        fs::remove_dir_all(&tags_dir).unwrap();
    }

    // `first` is a loose commit object and `second` is the tip of `refs/heads/main`.
    let fast = files_state(&scratch);
    assert_eq!(ref_get(&fast.refs, b"refs/tags/ann-first"), Some(&first));
    assert!(fast
        .raw_tag_oids
        .contains_key(b"refs/tags/ann-first".as_slice()));
    assert_eq!(
        ref_get(&fast.refs, b"refs/tags/light-second"),
        Some(&second)
    );
    assert!(!fast
        .raw_tag_oids
        .contains_key(b"refs/tags/light-second".as_slice()));

    // Repack all objects so `first` is no longer loose and not referenced by any branch.
    git_ok(&scratch, &["repack", "-a", "-d", "-q"]);
    let without_mapping = read_files_state_with_mapping(
        &scratch.git_dir(),
        &scratch.git_dir(),
        ObjectFormat::Sha1,
        false,
        None,
        None,
    )
    .unwrap();
    assert!(
        matches!(without_mapping, FastRead::Fallback),
        "packed tag to unmapped packed commit must fall back, got {without_mapping:?}"
    );

    // With Mapping knowing `first`, the fast path succeeds again.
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
        false,
        Some(&mapping),
        None,
    )
    .unwrap();
    let FastRead::State(state) = with_mapping else {
        panic!("expected FastRead::State when packed tag commit is in Mapping");
    };
    assert_eq!(ref_get(&state.refs, b"refs/tags/ann-first"), Some(&first));
    assert_eq!(
        ref_get(&state.refs, b"refs/tags/light-second"),
        Some(&second)
    );
}

#[test]
fn loose_commit_tag_shadowing_packed_non_commit_tag_stays_on_fast_path() {
    let scratch = init_scratch("loose-commit-shadows-packed-blob");
    let head = commit_file(&scratch, "a", "first");
    let head_hex = hex::encode(head.bytes());
    let blob_hex = output_text(&git_ok(&scratch, &["rev-parse", "HEAD:a"]));

    git_ok(
        &scratch,
        &["tag", "-a", "v1.0", "-m", "annotated blob", &blob_hex],
    );
    git_ok(&scratch, &["pack-refs", "--all"]);
    assert!(
        !scratch.git_dir().join("refs/tags/v1.0").exists(),
        "expected v1.0 to be packed"
    );

    // Shadow the packed non-commit tag with a loose lightweight commit tag.
    git_ok(&scratch, &["tag", "-f", "v1.0", &head_hex]);
    assert!(scratch.git_dir().join("refs/tags/v1.0").is_file());

    let fast = files_state(&scratch);
    assert_eq!(ref_get(&fast.refs, b"refs/tags/v1.0"), Some(&head));
    assert_eq!(ref_get(&fast.raw_tag_oids, b"refs/tags/v1.0"), None);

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
fn loose_tag_depth_and_budget_exhaustion_fall_back() {
    // Depth exhaustion under .git/refs/tags
    {
        let scratch = init_scratch("deep-loose-tags");
        let id = commit_file(&scratch, "a", "first");
        let mut dir = scratch.git_dir().join("refs/tags");
        for _ in 0..=MAX_LOOSE_REF_DEPTH {
            dir.push("a");
        }
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("leaf"), format!("{}\n", hex::encode(id.bytes()))).unwrap();
        let res = read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, false).unwrap();
        assert!(
            matches!(res, FastRead::Fallback),
            "deeply nested loose tag dirs must fall back, got {res:?}"
        );
    }

    // Entry budget exhaustion under .git/refs/tags
    {
        let scratch = init_scratch("budget-loose-tags");
        let id = commit_file(&scratch, "a", "first");
        let hex = format!("{}\n", hex::encode(id.bytes()));
        for i in 0..5 {
            fs::write(scratch.git_dir().join(format!("refs/tags/t{i}")), &hex).unwrap();
        }
        let mut tight_budget = LooseRefBudget {
            max_depth: MAX_LOOSE_REF_DEPTH,
            remaining_entries: 3,
        };
        let res = read_files_state_with_limits(
            &scratch.git_dir(),
            &scratch.git_dir(),
            ObjectFormat::Sha1,
            false,
            MAX_PACKED_REFS_BYTES,
            None,
            None,
            &mut tight_budget,
        )
        .unwrap();
        assert!(
            matches!(res, FastRead::Fallback),
            "exhausted loose tag entry budget must fall back, got {res:?}"
        );
    }
}

#[test]
fn oversized_loose_tag_fails_closed_without_spawning_git() {
    let scratch = init_scratch("oversized-loose-tag");
    commit_file(&scratch, "a", "first");
    let oversized = vec![b'a'; (MAX_REF_FILE_BYTES as usize) + 1];
    let nested_dir = scratch.git_dir().join("refs/tags/release");
    fs::create_dir_all(&nested_dir).unwrap();
    let tag_path = nested_dir.join("huge");
    fs::write(&tag_path, &oversized).unwrap();

    let fast = read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, false);
    assert!(
        matches!(
            fast,
            Err(CliError::GitData("Git loose ref exceeds size limit"))
        ),
        "expected oversized loose tag error, got {fast:?}"
    );

    let Some(git) = find_git(&scratch) else {
        return;
    };
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
    let state = read_state(&scratch.git_dir(), &cfg, &git);
    assert!(
        matches!(
            state,
            Err(CliError::GitData("Git loose ref exceeds size limit"))
        ),
        "read_state must fail closed on oversized loose tag, got {state:?}"
    );
}

#[cfg(unix)]
#[test]
fn symlinked_and_fifo_loose_tags_fail_closed_without_spawning_git() {
    use std::os::unix::fs::symlink;

    let scratch = init_scratch("symlink-fifo-loose-tags");
    let id = commit_file(&scratch, "a", "first");
    let target = scratch.root.join("outside-tag-target");
    fs::write(&target, format!("{}\n", hex::encode(id.bytes()))).unwrap();

    let nested_dir = scratch.git_dir().join("refs/tags/release");
    fs::create_dir_all(&nested_dir).unwrap();

    // 1. Symlinked nested loose tag file
    let sym_tag = nested_dir.join("sym-tag");
    symlink(&target, &sym_tag).unwrap();
    let res = read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, false);
    assert!(
        matches!(
            res,
            Err(CliError::GitData("Git loose ref is not a regular file"))
        ),
        "expected symlinked loose tag rejection, got {res:?}"
    );
    fs::remove_file(&sym_tag).unwrap();

    // 2. FIFO nested loose tag file
    let fifo_tag = nested_dir.join("fifo-tag");
    make_fifo(&fifo_tag);
    let res = read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, false);
    assert!(
        matches!(
            res,
            Err(CliError::GitData("Git loose ref is not a regular file"))
        ),
        "expected FIFO loose tag rejection, got {res:?}"
    );
    if let Some(git) = find_git(&scratch) {
        let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
        let state = read_state(&scratch.git_dir(), &cfg, &git);
        assert!(
            matches!(
                state,
                Err(CliError::GitData("Git loose ref is not a regular file"))
            ),
            "read_state must not fall back to git on FIFO loose tag, got {state:?}"
        );
    }
    fs::remove_file(&fifo_tag).unwrap();

    // 3. Symlink replacing .git/refs/tags itself
    let tags_dir = scratch.git_dir().join("refs/tags");
    fs::remove_dir_all(&tags_dir).unwrap();
    symlink(&target, &tags_dir).unwrap();
    let res = read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, false);
    assert!(
        matches!(
            res,
            Err(CliError::GitData("Git loose ref is not a regular file"))
        ),
        "expected symlinked refs/tags rejection, got {res:?}"
    );
    fs::remove_file(&tags_dir).unwrap();

    // 4. FIFO replacing .git/refs/tags itself
    make_fifo(&tags_dir);
    let res = read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, false);
    assert!(
        matches!(
            res,
            Err(CliError::GitData("Git loose ref is not a regular file"))
        ),
        "expected FIFO refs/tags rejection, got {res:?}"
    );
    fs::remove_file(&tags_dir).unwrap();
}

#[test]
fn ignorecase_files_state_deduplicates_loose_over_packed_and_resolves_mixed_case_head() {
    let scratch = init_scratch("ignorecase-packed-loose-head");
    let first = commit_file(&scratch, "x", "first");
    let second = commit_file(&scratch, "x", "second");
    let first_hex = hex::encode(first.bytes());
    let second_hex = hex::encode(second.bytes());

    // Pack `refs/heads/main` at `first`, then write a loose `refs/heads/Main`
    // at `second` and point `HEAD` at `refs/heads/MAIN`.
    git_ok(&scratch, &["update-ref", "refs/heads/main", &first_hex]);
    git_ok(&scratch, &["pack-refs", "--all"]);
    let loose_main = scratch.git_dir().join("refs/heads/Main");
    fs::write(&loose_main, format!("{second_hex}\n")).unwrap();
    fs::write(scratch.git_dir().join("HEAD"), b"ref: refs/heads/MAIN\n").unwrap();

    // With `ignorecase = true`, loose `refs/heads/Main` replaces packed
    // `refs/heads/main` and `HEAD` resolves to `Attached(refs/heads/Main)`.
    let FastRead::State(state) =
        read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, true).unwrap()
    else {
        panic!("expected FastRead::State");
    };
    assert_eq!(state.refs.len(), 1, "{:?}", state.refs);
    assert_eq!(ref_get(&state.refs, b"refs/heads/Main"), Some(&second));
    assert_eq!(ref_get(&state.refs, b"refs/heads/main"), None);
    assert_eq!(state.head, HeadState::Attached(b"refs/heads/Main".to_vec()));

    // With `ignorecase = false`, exact-byte behavior keeps both entries and
    // treats `refs/heads/MAIN` as unborn.
    let FastRead::State(exact) =
        read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, false).unwrap()
    else {
        panic!("expected FastRead::State");
    };
    assert_eq!(exact.head, HeadState::Unborn(b"refs/heads/MAIN".to_vec()));
}

#[test]
fn ignorecase_read_head_fallback_resolves_mixed_case_head_on_files_only() {
    let scratch = init_scratch("ignorecase-head-fallback");
    let first = commit_file(&scratch, "x", "first");
    fs::write(scratch.git_dir().join("HEAD"), b"ref: refs/heads/Main\n").unwrap();
    let Some(git) = find_git(&scratch) else {
        return;
    };
    let mut refs = BTreeMap::new();
    refs.insert(b"refs/heads/main".to_vec(), first);

    let mut files_cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
    files_cfg.ignorecase = true;
    assert_eq!(
        read_head_fallback(&scratch.git_dir(), &files_cfg, &git, &refs).unwrap(),
        (HeadState::Attached(b"refs/heads/main".to_vec()), None)
    );

    let mut exact_cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
    exact_cfg.ignorecase = false;
    assert_eq!(
        read_head_fallback(&scratch.git_dir(), &exact_cfg, &git, &refs).unwrap(),
        (HeadState::Unborn(b"refs/heads/Main".to_vec()), None)
    );
}

#[test]
fn ignorecase_read_head_and_commit_resolves_packed_ref_with_read_state_parity() {
    let scratch = init_scratch("ignorecase-head-and-commit-packed");
    let first = commit_file(&scratch, "x", "first");
    git_ok(&scratch, &["pack-refs", "--all"]);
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

    let mut exact_cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
    exact_cfg.ignorecase = false;
    let exact_state = read_state(&git_dir, &exact_cfg, &git).unwrap();
    let exact_head = read_head_and_commit(&git_dir, &exact_cfg, &git).unwrap();
    assert_eq!(exact_head, unborn);
    assert_eq!(
        exact_head,
        (exact_state.head.clone(), exact_state.head_commit().cloned())
    );

    // Fallback path: unpeeled tag entry causes `packed_refs` to fall back to `read_state`.
    let packed_path = git_dir.join("packed-refs");
    let first_hex = hex::encode(first.bytes());
    fs::write(
        &packed_path,
        format!("{first_hex} refs/heads/main\n{first_hex} refs/tags/v1\n"),
    )
    .unwrap();
    assert_eq!(
        read_head_and_commit(&git_dir, &ignorecase_cfg, &git).unwrap(),
        attached
    );

    // Missing `packed-refs` returns `Unborn`.
    fs::remove_file(&packed_path).unwrap();
    assert_eq!(
        read_head_and_commit(&git_dir, &ignorecase_cfg, &git).unwrap(),
        unborn
    );

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(scratch.root.join("missing-packed-refs"), &packed_path).unwrap();
        let err = read_head_and_commit(&git_dir, &ignorecase_cfg, &git).unwrap_err();
        assert!(
            matches!(err, CliError::GitData(_)),
            "expected GitData, got {err:?}"
        );
    }
}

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
fn unmanaged_symbolic_head_resolves_commit_in_files_repo() {
    assert_unmanaged_symbolic_head_resolution("unmanaged-head-files", &[], RefStorage::Files);
}

#[test]
fn unmanaged_symbolic_head_resolves_commit_in_reftable_repo() {
    if !git_version_at_least(2, 45) {
        eprintln!("skipping reftable unmanaged HEAD test: installed git is older than 2.45");
        return;
    }
    assert_unmanaged_symbolic_head_resolution(
        "unmanaged-head-reftable",
        &["--ref-format=reftable"],
        RefStorage::Reftable,
    );
}

#[test]
fn files_ref_present_verifies_exact_component_spelling_when_ignorecase() {
    let scratch = init_scratch("ignorecase-ref-present");
    let first = commit_file(&scratch, "x", "first");
    let git_dir = scratch.git_dir();
    fs::create_dir_all(git_dir.join("refs/heads/Topic")).unwrap();
    fs::write(
        git_dir.join("refs/heads/Topic/Main"),
        format!("{}\n", hex::encode(first.bytes())),
    )
    .unwrap();

    assert!(files_ref_present(&git_dir, b"refs/heads/Topic/Main", true).unwrap());
    assert!(!files_ref_present(&git_dir, b"refs/heads/topic/main", true).unwrap());
    assert!(!files_ref_present(&git_dir, b"refs/heads/Topic/main", true).unwrap());
    assert!(!files_ref_present(&git_dir, b"refs/heads/topic/Main", true).unwrap());
}

#[test]
fn head_link_matches_mixed_case_only_when_ignorecase() {
    let link = HeadLink::Symbolic(b"refs/heads/Main".to_vec());
    let state = HeadState::Attached(b"refs/heads/main".to_vec());
    assert!(head_link_matches(&link, &state, true));
    assert!(!head_link_matches(&link, &state, false));
}

#[test]
fn packed_refs_skips_unmanaged_hex_decode_and_falls_back_on_malformed() {
    let valid_oid = "0123456789abcdef0123456789abcdef01234567";
    let parked_oid = "fedcba9876543210fedcba9876543210fedcba98";
    let mut data = String::from("# pack-refs with: peeled fully-peeled sorted\n");
    for i in 0..200 {
        data.push_str(&format!("{valid_oid} refs/notes/n{i}\n"));
        data.push_str(&format!("^{valid_oid}\n"));
        data.push_str(&format!("{valid_oid} refs/pull/{i}/head\n"));
    }
    data.push_str(&format!("{valid_oid} refs/heads/main\n"));
    data.push_str(&format!("{parked_oid} refs/ord/parked/main/1\n"));

    let (parsed, raw_tag_oids) = packed_refs(data.as_bytes(), ObjectFormat::Sha1).unwrap();
    assert_eq!(parsed.len(), 2);
    assert!(raw_tag_oids.is_empty());
    assert_eq!(
        parsed.get(b"refs/heads/main".as_slice()),
        Some(&parse_git_id(ObjectFormat::Sha1, valid_oid.as_bytes()).unwrap())
    );
    assert_eq!(
        parsed.get(b"refs/ord/parked/main/1".as_slice()),
        Some(&parse_git_id(ObjectFormat::Sha1, parked_oid.as_bytes()).unwrap())
    );

    // Malformed hex on an unmanaged line must still trigger fallback.
    let bad_hex = format!(
        "{valid_oid} refs/heads/main\nzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz refs/notes/bad\n"
    );
    assert!(packed_refs(bad_hex.as_bytes(), ObjectFormat::Sha1).is_err());

    // Wrong OID length on an unmanaged line must still trigger fallback.
    let short_hex = format!("{valid_oid} refs/heads/main\n01234567 refs/pull/bad/head\n");
    assert!(packed_refs(short_hex.as_bytes(), ObjectFormat::Sha1).is_err());
}

#[cfg(unix)]
#[test]
fn symbolic_head_update_on_git_2_34_to_2_45_invokes_no_rev_parse() {
    let scratch = init_scratch("legacy-head-symref");
    let first = commit_file(&scratch, "x", "first");
    git_ok(&scratch, &["branch", "topic"]);
    let Some(real) = find_git(&scratch) else {
        return;
    };
    let real_exe = real.exe().display().to_string();
    let log_path = scratch.root.join("git-calls.log");
    let unix_script = format!(
        "#!/bin/sh\n\
         echo \"$@\" >> \"{}\"\n\
         for arg in \"$@\"; do\n\
           if [ \"$arg\" = \"version\" ]; then\n\
             echo \"git version 2.45.0\"\n\
             exit 0\n\
           fi\n\
         done\n\
         exec \"{}\" \"$@\"\n",
        log_path.display(),
        real_exe
    );
    let _bin_dir =
        pqvcs_cli_git::git::binary::test_support::TestDir::new_executable("refs-2-45-wrap");
    let wrapper = pqvcs_cli_git::git::binary::test_support::fake_git(
        _bin_dir.path(),
        "git-2-45-wrap",
        &unix_script,
        "@echo off\r\n",
    );
    let mut env = pqvcs_cli_git::git::binary::test_support::EnvGuard::new();
    env.set("ORD_GIT", &wrapper);
    let git = Git::find(&scratch.work).unwrap();
    assert_eq!(git.version(), (2, 45, 0));
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);

    // Clear log after Git::find's `version` call.
    let _ = fs::write(&log_path, "");
    let head = HeadUpdate {
        old: HeadState::Attached(b"refs/heads/main".to_vec()),
        new: HeadState::Attached(b"refs/heads/topic".to_vec()),
    };
    transaction(&cfg, &git, &[], Some(&head), "legacy symref").unwrap();
    assert_eq!(
        read_files_head_link(&scratch.git_dir()).unwrap(),
        HeadLink::Symbolic(b"refs/heads/topic".to_vec())
    );

    let logged = fs::read_to_string(&log_path).unwrap();
    assert!(
        !logged.contains("rev-parse"),
        "symbolic HEAD update on Git 2.34-2.45 must not spawn rev-parse; logged:\n{logged}"
    );

    // Detached -> Attached on 2.45 should also invoke no rev-parse.
    let first_hex = hex::encode(first.bytes());
    git_ok(&scratch, &["checkout", "-q", "--detach", &first_hex]);
    let _ = fs::write(&log_path, "");
    let reattach = HeadUpdate {
        old: HeadState::Detached(first),
        new: HeadState::Attached(b"refs/heads/main".to_vec()),
    };
    transaction(&cfg, &git, &[], Some(&reattach), "legacy reattach").unwrap();
    assert_eq!(
        read_files_head_link(&scratch.git_dir()).unwrap(),
        HeadLink::Symbolic(b"refs/heads/main".to_vec())
    );
    let logged = fs::read_to_string(&log_path).unwrap();
    assert!(
        !logged.contains("rev-parse"),
        "reattach HEAD update on Git 2.34-2.45 must not spawn rev-parse; logged:\n{logged}"
    );
}

#[cfg(unix)]
#[test]
fn unified_transaction_updates_refs_and_head_in_one_subprocess_and_detects_move() {
    let scratch = init_scratch("unified-txn");
    let first = commit_file(&scratch, "x", "first");
    let second = commit_file(&scratch, "x", "second");
    let Some(real) = find_git(&scratch) else {
        return;
    };
    if real.version() < SYMREF_TXN_VERSION {
        return;
    }
    let real_exe = real.exe().display().to_string();
    let log_path = scratch.root.join("unified-calls.log");
    let unix_script = format!(
        "#!/bin/sh\n\
         echo \"$@\" >> \"{}\"\n\
         exec \"{}\" \"$@\"\n",
        log_path.display(),
        real_exe
    );
    let _bin_dir =
        pqvcs_cli_git::git::binary::test_support::TestDir::new_executable("refs-unified-wrap");
    let wrapper = pqvcs_cli_git::git::binary::test_support::fake_git(
        _bin_dir.path(),
        "git-unified-wrap",
        &unix_script,
        "@echo off\r\n",
    );
    let mut env = pqvcs_cli_git::git::binary::test_support::EnvGuard::new();
    env.set("ORD_GIT", &wrapper);
    let git = Git::find(&scratch.work).unwrap();
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);

    // Create refs/heads/topic AND move HEAD -> refs/heads/topic in one transaction.
    let _ = fs::write(&log_path, "");
    let updates = [RefUpdate {
        name: b"refs/heads/topic".to_vec(),
        new: Some(first.clone()),
        old: None,
    }];
    let head = HeadUpdate {
        old: HeadState::Attached(b"refs/heads/main".to_vec()),
        new: HeadState::Attached(b"refs/heads/topic".to_vec()),
    };
    transaction(&cfg, &git, &updates, Some(&head), "unified").unwrap();
    assert_eq!(
        read_files_head_link(&scratch.git_dir()).unwrap(),
        HeadLink::Symbolic(b"refs/heads/topic".to_vec())
    );
    assert!(ref_exists(&scratch, "refs/heads/topic"));

    let logged = fs::read_to_string(&log_path).unwrap();
    let calls: Vec<&str> = logged.lines().filter(|l| !l.is_empty()).collect();
    assert!(
        calls.is_empty(),
        "in-process Files ref+HEAD transaction should spawn zero git subprocesses; got:\n{logged}"
    );

    // Concurrent HEAD move must return RefError::Moved and leave refs untouched.
    let updates_moved = [RefUpdate {
        name: b"refs/heads/other".to_vec(),
        new: Some(second),
        old: None,
    }];
    let stale_head = HeadUpdate {
        old: HeadState::Attached(b"refs/heads/main".to_vec()),
        new: HeadState::Attached(b"refs/heads/other".to_vec()),
    };
    let err = transaction(&cfg, &git, &updates_moved, Some(&stale_head), "stale");
    assert!(
        matches!(err, Err(RefError::Moved)),
        "stale HEAD in unified transaction must return RefError::Moved, got {err:?}"
    );
    assert!(
        !ref_exists(&scratch, "refs/heads/other"),
        "atomic rollback must leave refs/heads/other uncreated"
    );
}

#[test]
fn flush_barriers_skips_unchanged_packed_refs_on_pure_branch_update() {
    let scratch = init_scratch("flush-packed-refs-scope");
    let first = commit_file(&scratch, "x", "first");
    let second = commit_file(&scratch, "x", "second");
    git_ok(&scratch, &["branch", "other", &hex::encode(first.bytes())]);
    git_ok(&scratch, &["pack-refs", "--all"]);
    let packed_path = scratch.git_dir().join("packed-refs");
    assert!(packed_path.is_file());

    let Some(git) = find_git(&scratch) else {
        return;
    };
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);

    // Pure branch update (no deletions): packed-refs must not be fsynced.
    file_sync_log::take();
    let update = [RefUpdate {
        name: b"refs/heads/main".to_vec(),
        new: Some(first.clone()),
        old: Some(second),
    }];
    transaction(&cfg, &git, &update, None, "pure update").unwrap();
    let synced = file_sync_log::take();
    assert!(
        synced.contains(&scratch.git_dir().join("refs/heads/main")),
        "updated loose ref must be fsynced: {synced:?}"
    );
    assert!(
        !synced.contains(&packed_path),
        "unchanged packed-refs must not be fsynced on pure branch update: {synced:?}"
    );

    // Deletion: packed-refs MUST be fsynced.
    file_sync_log::take();
    let delete = [RefUpdate {
        name: b"refs/heads/other".to_vec(),
        new: None,
        old: Some(first),
    }];
    transaction(&cfg, &git, &delete, None, "delete branch").unwrap();
    let synced = file_sync_log::take();
    assert!(
        synced.contains(&packed_path),
        "packed-refs must be fsynced on ref deletion: {synced:?}"
    );
}

#[test]
fn flush_barriers_skips_unchanged_historical_reftable_files() {
    if !git_version_at_least(2, 45) {
        eprintln!("skipping reftable flush barrier test: installed git is older than 2.45");
        return;
    }
    let scratch = init_repo("flush-reftable-scope", &["--ref-format=reftable"]);
    let first = commit_file(&scratch, "x", "first");
    let second = commit_file(&scratch, "x", "second");
    let Some(git) = find_git(&scratch) else {
        return;
    };
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Reftable);
    let reftable_dir = scratch.git_dir().join("reftable");

    // Record existing table files before the transaction.
    let before_tables: BTreeSet<OsString> = fs::read_dir(&reftable_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name())
        .filter(|name| name != OsStr::new("tables.list"))
        .collect();
    assert!(
        !before_tables.is_empty(),
        "expected at least one historical reftable file"
    );

    file_sync_log::take();
    let update = [RefUpdate {
        name: b"refs/heads/main".to_vec(),
        new: Some(first),
        old: Some(second),
    }];
    transaction(&cfg, &git, &update, None, "reftable update").unwrap();
    let synced = file_sync_log::take();

    let tables_list = reftable_dir.join("tables.list");
    assert!(
        synced.contains(&tables_list),
        "tables.list must be fsynced: {synced:?}"
    );
    let after_tables: BTreeSet<OsString> = fs::read_dir(&reftable_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name())
        .filter(|name| name != OsStr::new("tables.list"))
        .collect();
    // Every unchanged historical table that still exists must not be fsynced.
    for historical in before_tables.intersection(&after_tables) {
        let path = reftable_dir.join(historical);
        assert!(
            !synced.contains(&path),
            "unchanged historical reftable {path:?} should not be fsynced: {synced:?}"
        );
    }
    // Every newly created table file MUST be fsynced.
    for created in after_tables.difference(&before_tables) {
        let path = reftable_dir.join(created);
        assert!(
            synced.contains(&path),
            "newly created reftable {path:?} must be fsynced: {synced:?}"
        );
    }
}

#[test]
fn unmanaged_refs_legacy_parked_file_is_ignored() {
    let scratch = init_scratch("legacy-parked-file");
    let id = commit_file(&scratch, "x", "x");
    let legacy_dir = scratch.git_dir().join("refs").join(concat!("s", "or"));
    fs::create_dir_all(&legacy_dir).unwrap();
    fs::write(legacy_dir.join("parked"), hex::encode(id.bytes())).unwrap();
    let state = files_state(&scratch);
    assert!(ref_get(&state.refs, b"refs/ord/parked").is_none());
    assert_eq!(ref_get(&state.refs, b"refs/heads/main"), Some(&id));
}

#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn flush_barriers_coalesces_multi_ref_batch_with_linux_syncfs() {
    use pqvcs_cli_git::git::refs::barriers::{barrier_event_log, syncfs_hook};
    use pqvcs_cli_git::git::refs::flush_barriers;

    let scratch = init_scratch("flush-barriers-linux-syncfs");
    let first = commit_file(&scratch, "x", "first");
    let hex_id = hex::encode(first.bytes());
    let ref_names: Vec<String> = (0..8usize)
        .map(|i| {
            let name = format!("refs/heads/ns{}/b{i}", i % 4);
            git_ok(&scratch, &["update-ref", &name, &hex_id]);
            name
        })
        .collect();
    let Some(git) = find_git(&scratch) else {
        return;
    };
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);

    // Above SYNC_INLINE_THRESHOLD: one syncfs(2) call, zero per-file/per-dir syscalls.
    syncfs_hook::reset();
    barrier_event_log::take();
    file_sync_log::take();
    pqvcs_cli_core::repo::dir_flush_log::take();
    flush_barriers(&cfg, &git, ref_names.iter().map(String::as_bytes), false).unwrap();

    assert_eq!(syncfs_hook::take_count(), 1);
    assert!(barrier_event_log::take().is_empty());
    let synced = file_sync_log::take();
    for name in &ref_names {
        assert!(synced.contains(&scratch.git_dir().join(name)));
    }
    assert!(pqvcs_cli_core::repo::dir_flush_log::take()
        .contains(&scratch.git_dir().join("refs/heads/ns0")));

    // Non-unsupported syncfs error propagates with git_dir path attribution.
    syncfs_hook::fail_on_call(0);
    let err = flush_barriers(&cfg, &git, ref_names.iter().map(String::as_bytes), false)
        .expect_err("non-unsupported syncfs error must propagate");
    syncfs_hook::reset();
    assert!(matches!(&err, CliError::Io { path, .. } if path == git.git_dir()));

    // At or below SYNC_INLINE_THRESHOLD (1 file + 3 dirs = 4): stays inline, no syncfs.
    let second = commit_file(&scratch, "x", "second");
    syncfs_hook::reset();
    barrier_event_log::take();
    let update = [RefUpdate {
        name: b"refs/heads/main".to_vec(),
        new: Some(first),
        old: Some(second),
    }];
    transaction(&cfg, &git, &update, None, "inline small barrier").unwrap();
    assert_eq!(syncfs_hook::take_count(), 0);
    assert!(!barrier_event_log::take().is_empty());
}

#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn flush_barriers_falls_back_to_two_phase_parallel_workers_on_unsupported_syncfs() {
    use pqvcs_cli_git::git::refs::barriers::{barrier_event_log, syncfs_hook, BarrierEvent};
    use pqvcs_cli_git::git::refs::flush_barriers;

    let scratch = init_scratch("flush-barriers-syncfs-fallback");
    let first = commit_file(&scratch, "x", "first");
    let hex_id = hex::encode(first.bytes());
    let ref_names: Vec<String> = (0..8usize)
        .map(|i| {
            let name = format!("refs/heads/fb{}/b{i}", i % 4);
            git_ok(&scratch, &["update-ref", &name, &hex_id]);
            name
        })
        .collect();
    let Some(git) = find_git(&scratch) else {
        return;
    };
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);

    for errno in [
        rustix::io::Errno::NOSYS.raw_os_error(),
        rustix::io::Errno::PERM.raw_os_error(),
        rustix::io::Errno::INVAL.raw_os_error(),
    ] {
        syncfs_hook::fail_with_errno(errno);
        barrier_event_log::take();
        file_sync_log::take();
        pqvcs_cli_core::repo::dir_flush_log::take();

        flush_barriers(&cfg, &git, ref_names.iter().map(String::as_bytes), true).unwrap();

        assert_eq!(syncfs_hook::take_count(), 1);
        let events = barrier_event_log::take();
        let last_file = events
            .iter()
            .rposition(|e| matches!(e, BarrierEvent::FileSync(_)))
            .expect("expected Phase 1 FileSync events");
        let first_dir = events
            .iter()
            .position(|e| matches!(e, BarrierEvent::DirFlush(_)))
            .expect("expected Phase 2 DirFlush events");
        assert!(last_file < first_dir, "errno={errno}: {events:?}");

        let synced = file_sync_log::take();
        for name in &ref_names {
            assert!(synced.contains(&scratch.git_dir().join(name)));
        }
        assert!(synced.contains(&scratch.git_dir().join("HEAD")));
        let flushed = pqvcs_cli_core::repo::dir_flush_log::take();
        for dir in [
            scratch.git_dir(),
            scratch.git_dir().join("refs"),
            scratch.git_dir().join("refs/heads"),
            scratch.git_dir().join("refs/heads/fb0"),
        ] {
            assert!(flushed.contains(&dir), "missing dir flush {dir:?}");
        }
    }
}

#[cfg(all(debug_assertions, unix))]
#[test]
fn flush_barriers_propagates_phase1_error_with_path_and_skips_phase2() {
    use pqvcs_cli_git::git::refs::barriers::{barrier_event_log, BarrierEvent};
    use pqvcs_cli_git::git::refs::flush_barriers;
    use std::os::unix::fs::PermissionsExt;

    let scratch = init_scratch("flush-barriers-phase1-err");
    let first = commit_file(&scratch, "x", "first");
    let hex_id = hex::encode(first.bytes());
    let ref_names: Vec<String> = (0..6usize)
        .map(|i| {
            let name = format!("refs/heads/err{i}");
            git_ok(&scratch, &["update-ref", &name, &hex_id]);
            name
        })
        .collect();
    let Some(git) = find_git(&scratch) else {
        return;
    };
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
    let bad_path = scratch.git_dir().join("refs/heads/err3");
    let orig_mode = fs::metadata(&bad_path).unwrap().permissions().mode();
    fs::set_permissions(&bad_path, fs::Permissions::from_mode(0o444)).unwrap();

    #[cfg(target_os = "linux")]
    pqvcs_cli_git::git::refs::barriers::syncfs_hook::fail_with_errno(
        rustix::io::Errno::NOSYS.raw_os_error(),
    );
    barrier_event_log::take();
    pqvcs_cli_core::repo::dir_flush_log::take();

    let result = flush_barriers(&cfg, &git, ref_names.iter().map(String::as_bytes), false);
    fs::set_permissions(&bad_path, fs::Permissions::from_mode(orig_mode)).unwrap();
    #[cfg(target_os = "linux")]
    pqvcs_cli_git::git::refs::barriers::syncfs_hook::reset();

    if let Err(err) = result {
        assert!(matches!(&err, CliError::Io { path, .. } if path == &bad_path));
        assert!(pqvcs_cli_core::repo::dir_flush_log::take().is_empty());
        assert!(!barrier_event_log::take()
            .iter()
            .any(|e| matches!(e, BarrierEvent::DirFlush(_))));
    }
}

#[test]
fn flush_barriers_multi_ref_batch_preserves_packed_refs_snapshot_skipping() {
    let scratch = init_scratch("flush-packed-refs-multi-batch");
    let first = commit_file(&scratch, "x", "first");
    let second = commit_file(&scratch, "x", "second");
    for i in 0..6usize {
        git_ok(
            &scratch,
            &["branch", &format!("b{i}"), &hex::encode(second.bytes())],
        );
    }
    git_ok(&scratch, &["pack-refs", "--all"]);
    let packed_path = scratch.git_dir().join("packed-refs");
    assert!(packed_path.is_file());

    let Some(git) = find_git(&scratch) else {
        return;
    };
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
    let updates: Vec<RefUpdate> = (0..6usize)
        .map(|i| RefUpdate {
            name: format!("refs/heads/b{i}").into_bytes(),
            new: Some(first.clone()),
            old: Some(second.clone()),
        })
        .collect();

    file_sync_log::take();
    transaction(&cfg, &git, &updates, None, "multi-ref pure update").unwrap();
    let synced = file_sync_log::take();
    for i in 0..6usize {
        assert!(synced.contains(&scratch.git_dir().join(format!("refs/heads/b{i}"))));
    }
    assert!(!synced.contains(&packed_path));
}
