use super::*;
use pqvcs_cli_agent as _;

#[test]
fn run_list_index_matches_legacy_helpers_on_malformed_logs() {
    let mut f = fixture();
    init(&mut f);
    let view_id = f.idx.current_view().unwrap().clone();

    let dup_run = [0x11; 16];
    let ooo_end_run = [0x12; 16];
    let same_signer_closed_run = [0x13; 16];
    let double_close_run = [0x14; 16];

    let a_dup = agent_within(&f, dup_run, 0, u64::MAX);
    let a_ooo = agent_within(&f, ooo_end_run, 0, u64::MAX);
    let a_same = agent_within(&f, same_signer_closed_run, 0, u64::MAX);
    let a_double = agent_within(&f, double_close_run, 0, u64::MAX);

    // 1. Out-of-order RUN_END before RUN_START for ooo_end_run.
    append_raw_op(
        &f.repo,
        &a_ooo,
        op_type::RUN_END,
        Some(ooo_end_run),
        vec![view_id.clone()],
        vec![view_id.clone()],
    );
    append_raw_op(
        &f.repo,
        &a_ooo,
        op_type::RUN_START,
        Some(ooo_end_run),
        vec![view_id.clone()],
        vec![view_id.clone()],
    );

    // 2. Duplicate RUN_START records for dup_run, then RUN_END.
    append_raw_op(
        &f.repo,
        &a_dup,
        op_type::RUN_START,
        Some(dup_run),
        vec![view_id.clone()],
        vec![view_id.clone()],
    );
    append_raw_op(
        &f.repo,
        &a_dup,
        op_type::RUN_START,
        Some(dup_run),
        vec![view_id.clone()],
        vec![view_id.clone()],
    );
    append_raw_op(
        &f.repo,
        &a_dup,
        op_type::RUN_END,
        Some(dup_run),
        vec![view_id.clone()],
        vec![view_id.clone()],
    );

    // 3. Malformed RUN_CLOSED signed by start.signer (must not double-count).
    let same_start = append_raw_op(
        &f.repo,
        &a_same,
        op_type::RUN_START,
        Some(same_signer_closed_run),
        vec![view_id.clone()],
        vec![view_id.clone()],
    );
    append_raw_op(
        &f.repo,
        &a_same,
        op_type::RUN_CLOSED,
        Some(same_signer_closed_run),
        vec![view_id.clone(), same_start],
        vec![view_id.clone()],
    );

    // 4. Both RUN_END and a later RUN_CLOSED targeting the same start.
    let double_start = append_raw_op(
        &f.repo,
        &a_double,
        op_type::RUN_START,
        Some(double_close_run),
        vec![view_id.clone()],
        vec![view_id.clone()],
    );
    append_raw_op(
        &f.repo,
        &a_double,
        op_type::RUN_END,
        Some(double_close_run),
        vec![view_id.clone()],
        vec![view_id.clone()],
    );
    append_raw_op(
        &f.repo,
        &f.device,
        op_type::RUN_CLOSED,
        None,
        vec![view_id.clone(), double_start],
        vec![view_id],
    );

    let (replayed, _) = OpIndex::open_read_only(&f.repo).unwrap();
    assert_run_index_parity(&f.repo, &replayed);

    // Specifically verify same_signer_closed_run has count 2 (not 3 from double-counting).
    let run_index = RunListIndex::build(&replayed);
    let same_entry = run_index
        .entries
        .iter()
        .find(|e| e.start.run.as_deref() == Some(&same_signer_closed_run[..]))
        .unwrap();
    let same_end = run_index.end_of(same_entry);
    assert_eq!(run_index.operation_count(same_entry.start, same_end), 2);
}

#[test]
fn format_duration_handles_open_seconds_minutes_and_hours() {
    assert_eq!(format_duration(None), "-");
    assert_eq!(format_duration(Some(0)), "0s");
    assert_eq!(format_duration(Some(12)), "12s");
    assert_eq!(format_duration(Some(59)), "59s");
    assert_eq!(format_duration(Some(60)), "1m 00s");
    assert_eq!(format_duration(Some(225)), "3m 45s");
    assert_eq!(format_duration(Some(3_599)), "59m 59s");
    assert_eq!(format_duration(Some(3_600)), "1h 00m");
    assert_eq!(format_duration(Some(3_720)), "1h 02m");
    assert_eq!(format_duration(Some(90_000)), "25h 00m");
}

#[test]
fn run_list_index_tracks_undo_run_and_clears_when_undo_run_is_undone() {
    let mut f = fixture();
    let wc = init(&mut f);
    let v0 = current_view(&f.repo, &f.idx).unwrap();
    let run = [0x61; 16];
    let agent = agent_within(&f, run, 0, u64::MAX);

    let start_id = record(
        &f.repo,
        &mut f.idx,
        &agent,
        op_type::RUN_START,
        &v0,
        &[],
        None,
    )
    .unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &agent,
        op_type::RUN_END,
        &v0,
        &[],
        None,
    )
    .unwrap();

    assert_run_index_parity(&f.repo, &f.idx);
    assert!(!run_is_undone(&f.idx, &start_id));

    // Record UNDO_RUN targeting start_id.
    let undo_run_id = record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::UNDO_RUN,
        &v0,
        std::slice::from_ref(&wc),
        Some(&start_id),
    )
    .unwrap();
    assert_run_index_parity(&f.repo, &f.idx);
    assert!(run_is_undone(&f.idx, &start_id));

    // Plain UNDO targeting the UNDO_RUN marks the UNDO_RUN undone, so the run is no longer undone.
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::UNDO,
        &v0,
        &[],
        Some(&undo_run_id),
    )
    .unwrap();
    assert_run_index_parity(&f.repo, &f.idx);
    assert!(!run_is_undone(&f.idx, &start_id));
}

#[test]
fn changed_summary_by_run_aggregates_multi_step_binary_symlink_and_oversized() {
    use pqvcs_kernel::chunk::{store_file, ChunkerParams};
    use pqvcs_kernel::history::{Tree, TreeEntry};

    let mut f = fixture();
    let wc = init(&mut f);
    let params = ChunkerParams::default();
    let hash = f.repo.config().hash;

    let make_blob = |bytes: &[u8]| store_file(f.repo.store(), hash, bytes, &params).unwrap();
    let store_tree = |entries: Vec<TreeEntry>| {
        let tree = Tree::new(entries).unwrap();
        f.repo.store().put(&tree.encode().unwrap()).unwrap()
    };
    let make_view = |tree_id: ObjectId, parent: &ObjectId, desc: &[u8]| {
        let change = Change {
            id: ChangeId::random().unwrap(),
            parents: vec![parent.clone()],
            predecessors: vec![],
            tree: tree_id,
            description: desc.to_vec(),
            time: SystemClock.now(),
        };
        let rev = f.repo.store().put(&change.encode().unwrap()).unwrap();
        (View::new(rev.clone(), vec![]).unwrap(), rev)
    };

    // Initial tree with mod.txt, del.txt, revert.txt.
    let base_mod = make_blob(b"line1\nline2\n");
    let base_del = make_blob(b"old1\nold2\nold3\n");
    let base_rev = make_blob(b"same\n");
    let t0 = store_tree(vec![
        TreeEntry {
            name: b"del.txt".to_vec(),
            kind: EntryKind::File,
            target: base_del.clone(),
        },
        TreeEntry {
            name: b"mod.txt".to_vec(),
            kind: EntryKind::File,
            target: base_mod.clone(),
        },
        TreeEntry {
            name: b"revert.txt".to_vec(),
            kind: EntryKind::File,
            target: base_rev.clone(),
        },
    ]);
    let (v0, r0) = make_view(t0, &wc, b"base");
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::SNAPSHOT,
        &v0,
        std::slice::from_ref(&r0),
        None,
    )
    .unwrap();

    let run = [0x62; 16];
    let agent = agent_within(&f, run, 0, u64::MAX);
    record(
        &f.repo,
        &mut f.idx,
        &agent,
        op_type::RUN_START,
        &v0,
        &[],
        None,
    )
    .unwrap();

    // Step 1: add add.txt, ephemeral.txt, bin.dat, invalid_utf8.dat, link.sym, big.txt; modify mod.txt & revert.txt; delete del.txt.
    let add1 = make_blob(b"a1\n");
    let eph = make_blob(b"temp\n");
    let bin = make_blob(b"\x89PNG\x00\x01");
    let invalid_utf8 = make_blob(b"hello \xff\xfe world\n");
    let sym = make_blob(b"target");
    let big = make_blob(&vec![b'a'; (MAX_DIFFSTAT_BYTES as usize) + 64]);
    let mod1 = make_blob(b"line1\nchanged\n");
    let rev1 = make_blob(b"different\n");
    let t1 = store_tree(vec![
        TreeEntry {
            name: b"add.txt".to_vec(),
            kind: EntryKind::File,
            target: add1,
        },
        TreeEntry {
            name: b"big.txt".to_vec(),
            kind: EntryKind::File,
            target: big.clone(),
        },
        TreeEntry {
            name: b"bin.dat".to_vec(),
            kind: EntryKind::File,
            target: bin.clone(),
        },
        TreeEntry {
            name: b"ephemeral.txt".to_vec(),
            kind: EntryKind::File,
            target: eph,
        },
        TreeEntry {
            name: b"invalid_utf8.dat".to_vec(),
            kind: EntryKind::File,
            target: invalid_utf8.clone(),
        },
        TreeEntry {
            name: b"link.sym".to_vec(),
            kind: EntryKind::Symlink,
            target: sym.clone(),
        },
        TreeEntry {
            name: b"mod.txt".to_vec(),
            kind: EntryKind::File,
            target: mod1,
        },
        TreeEntry {
            name: b"revert.txt".to_vec(),
            kind: EntryKind::File,
            target: rev1,
        },
    ]);
    let (v1, r1) = make_view(t1, &r0, b"step one");
    record(
        &f.repo,
        &mut f.idx,
        &agent,
        op_type::SNAPSHOT,
        &v1,
        std::slice::from_ref(&r1),
        None,
    )
    .unwrap();

    // Step 2: update add.txt (2 lines), update mod.txt (add line3, keep line1, drop line2),
    // delete ephemeral.txt, revert revert.txt back to base_rev.
    let add2 = make_blob(b"a1\na2\n");
    let mod2 = make_blob(b"line1\nline2_new\nline3\n");
    let t2 = store_tree(vec![
        TreeEntry {
            name: b"add.txt".to_vec(),
            kind: EntryKind::File,
            target: add2,
        },
        TreeEntry {
            name: b"big.txt".to_vec(),
            kind: EntryKind::File,
            target: big,
        },
        TreeEntry {
            name: b"bin.dat".to_vec(),
            kind: EntryKind::File,
            target: bin,
        },
        TreeEntry {
            name: b"invalid_utf8.dat".to_vec(),
            kind: EntryKind::File,
            target: invalid_utf8,
        },
        TreeEntry {
            name: b"link.sym".to_vec(),
            kind: EntryKind::Symlink,
            target: sym,
        },
        TreeEntry {
            name: b"mod.txt".to_vec(),
            kind: EntryKind::File,
            target: mod2,
        },
        TreeEntry {
            name: b"revert.txt".to_vec(),
            kind: EntryKind::File,
            target: base_rev,
        },
    ]);
    let (v2, r2) = make_view(t2, &r1, b"step two");
    record(
        &f.repo,
        &mut f.idx,
        &agent,
        op_type::SNAPSHOT,
        &v2,
        std::slice::from_ref(&r2),
        None,
    )
    .unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &agent,
        op_type::RUN_END,
        &v2,
        &[],
        None,
    )
    .unwrap();

    let start = resolve_run(&f.idx, &hex::encode(run)).unwrap();
    let end = run_end(&f.idx, start);
    let summary = changed_summary_by_run(&f.repo, &f.idx, start, end).unwrap();
    let legacy_paths = changed_by_run(&f.repo, &f.idx, start, end).unwrap();
    let summary_paths: BTreeSet<Vec<u8>> = summary.iter().map(|s| s.path.clone()).collect();
    assert_eq!(summary_paths, legacy_paths);

    let by_path: HashMap<&[u8], &FileChangeSummary> =
        summary.iter().map(|s| (s.path.as_slice(), s)).collect();
    assert_eq!(
        by_path[b"add.txt".as_slice()],
        &FileChangeSummary {
            path: b"add.txt".to_vec(),
            action: FileAction::Added,
            stat: DiffStat::Lines {
                added: 2,
                removed: 0
            },
        }
    );
    assert_eq!(
        by_path[b"mod.txt".as_slice()],
        &FileChangeSummary {
            path: b"mod.txt".to_vec(),
            action: FileAction::Modified,
            stat: DiffStat::Lines {
                added: 2,
                removed: 1
            },
        }
    );
    assert_eq!(
        by_path[b"del.txt".as_slice()],
        &FileChangeSummary {
            path: b"del.txt".to_vec(),
            action: FileAction::Deleted,
            stat: DiffStat::Lines {
                added: 0,
                removed: 3
            },
        }
    );
    assert_eq!(by_path[b"bin.dat".as_slice()].stat, DiffStat::Binary);
    assert_eq!(
        by_path[b"invalid_utf8.dat".as_slice()].stat,
        DiffStat::Binary
    );
    assert_eq!(by_path[b"link.sym".as_slice()].stat, DiffStat::Unavailable);
    assert_eq!(by_path[b"big.txt".as_slice()].stat, DiffStat::Unavailable);
    assert_eq!(
        by_path[b"revert.txt".as_slice()],
        &FileChangeSummary {
            path: b"revert.txt".to_vec(),
            action: FileAction::Modified,
            stat: DiffStat::Lines {
                added: 0,
                removed: 0
            },
        }
    );
    assert_eq!(
        by_path[b"ephemeral.txt".as_slice()],
        &FileChangeSummary {
            path: b"ephemeral.txt".to_vec(),
            action: FileAction::Deleted,
            stat: DiffStat::Lines {
                added: 0,
                removed: 0
            },
        }
    );

    let timeline = run_timeline(&f.repo, &f.idx, start, end).unwrap();
    assert_eq!(timeline.len(), 4);
    assert_eq!(timeline[0].op_type, op_type::RUN_START);
    assert_eq!(timeline[1].op_type, op_type::SNAPSHOT);
    assert_eq!(
        timeline[1].description.as_deref(),
        Some(b"step one".as_slice())
    );
    assert_eq!(timeline[2].op_type, op_type::SNAPSHOT);
    assert_eq!(
        timeline[2].description.as_deref(),
        Some(b"step two".as_slice())
    );
    assert_eq!(timeline[3].op_type, op_type::RUN_END);
}

#[test]
fn filter_changed_paths_handles_files_dirs_excludes_and_case_sensitivity() {
    let changed: BTreeSet<Vec<u8>> = [
        b"src/app.rs".to_vec(),
        b"src/lib.rs".to_vec(),
        b"Docs/Guide.md".to_vec(),
        b"config.toml".to_vec(),
    ]
    .into_iter()
    .collect();

    // Directory prefix + exclude.
    let filtered = filter_changed_paths(
        &changed,
        &[b"src".to_vec()],
        &[b"src/lib.rs".to_vec()],
        false,
        "abcd",
    )
    .unwrap();
    assert_eq!(filtered, BTreeSet::from([b"src/app.rs".to_vec()]));

    // Empty include (`.`) matches all, minus exclude.
    let filtered =
        filter_changed_paths(&changed, &[Vec::new()], &[b"src".to_vec()], false, "abcd").unwrap();
    assert_eq!(
        filtered,
        BTreeSet::from([b"Docs/Guide.md".to_vec(), b"config.toml".to_vec()])
    );

    // Requested path not changed by run errors clearly.
    let err =
        filter_changed_paths(&changed, &[b"missing.rs".to_vec()], &[], false, "abcd").unwrap_err();
    assert!(matches!(
        err,
        CliError::PathNotChangedByRun { ref path, ref run }
            if path == b"missing.rs" && run == "abcd"
    ));

    // Case-sensitive rejects wrong case; case-insensitive resolves unambiguously.
    assert!(
        filter_changed_paths(&changed, &[b"docs/guide.md".to_vec()], &[], false, "abcd",).is_err()
    );
    let ci =
        filter_changed_paths(&changed, &[b"docs/guide.md".to_vec()], &[], true, "abcd").unwrap();
    assert_eq!(ci, BTreeSet::from([b"Docs/Guide.md".to_vec()]));

    // Case-insensitive rejects ambiguous spellings.
    let ambiguous_changed: BTreeSet<Vec<u8>> = [b"Notes.txt".to_vec(), b"notes.txt".to_vec()]
        .into_iter()
        .collect();
    let err = filter_changed_paths(
        &ambiguous_changed,
        &[b"NOTES.TXT".to_vec()],
        &[],
        true,
        "abcd",
    )
    .unwrap_err();
    assert!(
        matches!(err, CliError::Kernel(KernelError::InvalidParams(msg)) if msg.contains("ambiguous")),
        "unexpected error: {err:?}"
    );
}

#[test]
fn scope_pattern_validation_accepts_relative_globs_and_rejects_bad_inputs() {
    assert_eq!(normalize_scope_pattern("docs/**").unwrap(), b"docs/**");
    assert_eq!(normalize_scope_pattern("./docs/**").unwrap(), b"docs/**");
    assert_eq!(
        normalize_scope_pattern("crates/./a/*.rs").unwrap(),
        b"crates/a/*.rs"
    );
    assert_eq!(
        normalize_scope_pattern("Cargo.lock").unwrap(),
        b"Cargo.lock"
    );

    for bad in [
        "",
        ".",
        "./",
        "../outside",
        "docs/../outside",
        "/etc/passwd",
        "\\etc\\passwd",
        "C:/Windows/System32",
        "docs\\**",
        "docs/",
        "docs//guide.md",
        "!Cargo.lock",
        "docs/\0bad",
    ] {
        assert!(
            matches!(normalize_scope_pattern(bad), Err(CliError::BadAgentArgs(_))),
            "expected BadAgentArgs for {bad:?}"
        );
    }
}

#[test]
fn build_delegation_patterns_defaults_to_wildcard_only_when_scope_omitted() {
    assert_eq!(
        build_delegation_patterns(&[], &[]).unwrap(),
        vec![b"**".to_vec()]
    );
    assert_eq!(
        build_delegation_patterns(&["docs/**".to_owned()], &[]).unwrap(),
        vec![b"docs/**".to_vec()]
    );
    assert_eq!(
        build_delegation_patterns(
            &["crates/**".to_owned(), "docs/**".to_owned()],
            &["Cargo.lock".to_owned(), ".github/**".to_owned()],
        )
        .unwrap(),
        vec![
            b"crates/**".to_vec(),
            b"docs/**".to_vec(),
            b"!Cargo.lock".to_vec(),
            b"!.github/**".to_vec(),
        ]
    );
    assert_eq!(
        build_delegation_patterns(&[], &["Cargo.lock".to_owned()]).unwrap(),
        vec![b"**".to_vec(), b"!Cargo.lock".to_vec()]
    );
}

#[test]
fn run_metadata_atomic_write_read_missing_and_malformed_handling() {
    let mut f = fixture();
    init(&mut f);
    let run = [0x42; 16];
    let run_dir = f.repo.dir().join("runs").join(hex::encode(run));
    fs::create_dir_all(&run_dir).unwrap();

    // Missing metadata file returns default (all None).
    assert_eq!(read_run_metadata(&f.repo, &run), RunMetadata::default());

    // Initial write without exit code, then atomic update with exit code.
    let initial = RunMetadata {
        description: Some("Fix tests".to_owned()),
        command: Some(vec!["cargo".to_owned(), "test".to_owned()]),
        exit_code: None,
    };
    write_run_metadata(&f.repo, &run, &initial).unwrap();
    assert_eq!(read_run_metadata(&f.repo, &run), initial);

    let updated = RunMetadata {
        exit_code: Some(-1_073_741_819),
        ..initial
    };
    write_run_metadata(&f.repo, &run, &updated).unwrap();
    assert_eq!(read_run_metadata(&f.repo, &run), updated);

    // No temp files left behind in run directory.
    let entries: Vec<String> = fs::read_dir(&run_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(entries, vec!["metadata".to_owned()]);

    // Malformed metadata file returns default cleanly.
    fs::write(run_dir.join("metadata"), b"corrupt-metadata-bytes").unwrap();
    assert_eq!(read_run_metadata(&f.repo, &run), RunMetadata::default());

    // Oversized metadata file returns default cleanly.
    fs::write(run_dir.join("metadata"), vec![b'x'; 70_000]).unwrap();
    assert_eq!(read_run_metadata(&f.repo, &run), RunMetadata::default());
}

#[test]
fn expired_delegation_retains_metadata_exit_code_in_run_summary() {
    let mut f = fixture();
    init(&mut f);
    let run = [0x99; 16];
    let agent = agent_within(&f, run, 0, 1);
    let Signer::Agent { delegation, .. } = &agent else {
        panic!("expected agent signer");
    };
    publish_delegation(&f.repo, &run, delegation, f.device.key().public()).unwrap();
    let view_id = f.idx.current_view().unwrap().clone();
    let start_id = append_raw_op(
        &f.repo,
        &agent,
        op_type::RUN_START,
        Some(run),
        vec![view_id.clone()],
        vec![view_id],
    );
    let (mut idx, _) = OpIndex::open(&f.repo).unwrap();

    let meta = RunMetadata {
        description: Some("Long-running task".to_owned()),
        command: Some(vec!["cargo".to_owned(), "test".to_owned()]),
        exit_code: Some(9),
    };
    write_run_metadata(&f.repo, &run, &meta).unwrap();

    // Delegation already expired, so end_run records nothing and returns AgentWindow.
    let err = end_run(&f.repo, &mut idx, &agent, false).unwrap_err();
    assert!(matches!(err, CliError::AgentWindow), "{err}");
    assert!(idx.run_is_open(&start_id));

    let start = idx
        .ops()
        .iter()
        .find(|op| op.op_id == start_id)
        .expect("start op");
    let end = run_end(&idx, start);
    let summary = summarize_run(&f.repo, &idx, start, end).unwrap();
    assert_eq!(summary.status, RunStatus::Dead);
    assert_eq!(summary.description.as_deref(), Some("Long-running task"));
    assert_eq!(
        summary.command.as_deref(),
        Some(&["cargo".to_owned(), "test".to_owned()][..])
    );
    assert_eq!(summary.exit_code, Some(9));
}

#[test]
fn check_args_validates_message_length_bounds() {
    let base_args = |message: Option<String>| AgentArgs {
        subcommand: None,
        profile: None,
        name: None,
        hours: None,
        scope: vec![],
        deny_path: vec![],
        message,
        no_default_deny: false,
        allow_expired_exit: false,
        command: vec![OsString::from("true")],
    };
    assert!(check_args(&base_args(None)).is_ok());
    assert!(check_args(&base_args(Some("Fix tests".to_owned()))).is_ok());
    assert!(check_args(&base_args(Some("x".repeat(4096)))).is_ok());
    assert!(matches!(
        check_args(&base_args(Some(String::new()))),
        Err(CliError::BadAgentArgs(_))
    ));
    assert!(matches!(
        check_args(&base_args(Some("x".repeat(4097)))),
        Err(CliError::BadAgentArgs(_))
    ));
}
