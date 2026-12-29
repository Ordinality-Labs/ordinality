use super::{
    assert_marker_rejected, commit_on_ref, commit_on_ref_in, detach_head_in,
    detach_head_on_unbranched_commit_in, fake_git, fault, fs, import_and_undo,
    index_retry_delay_ms, install_race_commits, load, logical_sync_state, marker_path, op_type,
    parse_marker, real_git, remove_marker_line, resume_export, undo, write_marker, Arc, BTreeMap,
    BTreeSet, CliError, EnvGuard, GitId, GitState, GitSyncRecord, HeadState, Interference, Marker,
    MarkerRescue, Mutex, ObjectFormat, ObjectId, OpIndex, PendingIndex, PendingStage, ResetTarget,
    Scratch, View,
};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::store::ObjectStore;

#[test]
fn index_retry_delay_override_parses_valid_values_and_falls_back() {
    assert_eq!(index_retry_delay_ms(200, None), 200);
    assert_eq!(index_retry_delay_ms(200, Some("0")), 0);
    assert_eq!(index_retry_delay_ms(200, Some("15")), 15);
    assert_eq!(index_retry_delay_ms(200, Some("")), 200);
    assert_eq!(index_retry_delay_ms(200, Some("not-a-number")), 200);
}

#[test]
fn first_export_writes_refs_head_index_operation_and_removes_marker() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();

    let head = scratch.git(&["symbolic-ref", "HEAD"]);
    assert_eq!(head, b"refs/heads/main\n");
    let main = scratch.git(&["rev-parse", "--verify", "refs/heads/main"]);
    assert_eq!(main.len(), 41, "sha-1 hex plus newline: {main:?}");
    assert_eq!(scratch.git(&["ls-files"]), b"");
    assert_eq!(scratch.export_operations(), 1);
    assert!(!marker_path(&scratch.fixture.repo).exists());
    let last = scratch.fixture.idx.ops().last().unwrap();
    assert_eq!(last.op_type, op_type::GIT_EXPORT);
    assert!(
        last.created.is_empty(),
        "an export normally creates no ord revisions"
    );
}

#[test]
fn ownership_refusal_turns_export_off_without_error_or_refs() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    let _bin_dir = pqvcs_cli_git::git::binary::test_support::TestDir::new_executable(
        "sync-ownership-refusing-git",
    );
    let fake = fake_git(
        _bin_dir.path(),
        "ownership-refusing-git",
        "#!/bin/sh\nfor arg in \"$@\"; do\n    if [ \"$arg\" = version ]; then\n        echo 'git version 2.40.0'\n        exit 0\n    fi\n    if [ \"$arg\" = rev-parse ]; then\n        echo 'fatal: detected dubious ownership' >&2\n        exit 128\n    fi\ndone\nexit 0\n",
        "@echo off\r\n:scan\r\nif \"%~1\"==\"\" exit /b 0\r\nif \"%~1\"==\"version\" (\r\n  echo git version 2.40.0\r\n  exit /b 0\r\n)\r\nif \"%~1\"==\"rev-parse\" (\r\n  >&2 echo fatal: detected dubious ownership\r\n  exit /b 128\r\n)\r\nshift\r\ngoto scan\r\n",
    );
    let mut env = EnvGuard::new();
    env.set("ORD_GIT", &fake);
    let operations = scratch.fixture.idx.ops().len();

    scratch.export().unwrap();

    assert_eq!(scratch.fixture.idx.ops().len(), operations);
    assert_eq!(scratch.main(), None);
    assert!(!marker_path(&scratch.fixture.repo).exists());
}

#[test]
fn m7_git_publication_lost_acknowledgement_reconciles_without_a_duplicate_export() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    fault::set(|point| matches!(point, fault::Point::OperationRecorded));
    assert!(scratch.export().is_err());
    fault::clear();
    assert!(marker_path(&scratch.fixture.repo).exists());
    assert_eq!(scratch.export_operations(), 1);

    resume_export(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
    )
    .unwrap();
    assert_eq!(scratch.export_operations(), 1);
    assert!(!marker_path(&scratch.fixture.repo).exists());
}

#[test]
fn marker_round_trips_and_rejects_unknown_keys() {
    let scratch = Scratch::new();
    let sync = ObjectId::of(
        scratch.fixture.repo.config().hash,
        &GitSyncRecord::new(
            ObjectFormat::Sha1,
            HeadState::Unborn(b"refs/heads/main".to_vec()),
            vec![],
            vec![],
            vec![],
        )
        .unwrap(),
    )
    .unwrap();
    let marker = Marker {
        workspace: Some(scratch.fixture.repo.workspace_name().to_owned()),
        sync: sync.clone(),
        from: None,
        before_head: Some(HeadState::Detached(
            GitId::new(ObjectFormat::Sha1, &[8; 20]).unwrap(),
        )),
        before_head_commit: Some(Some(GitId::new(ObjectFormat::Sha1, &[8; 20]).unwrap())),
        before_refs: Some(BTreeMap::from([
            (b"refs/heads/main".to_vec(), None),
            (
                b"refs/heads/topic".to_vec(),
                Some(GitId::new(ObjectFormat::Sha1, &[9; 20]).unwrap()),
            ),
        ])),
        index: Some(PendingIndex {
            stage: PendingStage::Reset,
            target: Some(ResetTarget::Commit(
                GitId::new(ObjectFormat::Sha1, &[7; 20]).unwrap(),
            )),
            sparse: vec![b"dir/file".to_vec()],
            staged: Some(GitId::new(ObjectFormat::Sha1, &[8; 20]).unwrap()),
        }),
        rescue: Some(MarkerRescue {
            revision: sync.clone(),
            staged_tree: Some(GitId::new(ObjectFormat::Sha1, &[6; 20]).unwrap()),
        }),
        exported: Some(sync),
        operation_cursor: Some(17),
    };
    write_marker(&scratch.fixture.repo, &marker).unwrap();
    let read = parse_marker(&scratch.fixture.repo, ObjectFormat::Sha1).unwrap();
    assert_eq!(read.workspace, marker.workspace);
    assert_eq!(read.sync, marker.sync);
    assert_eq!(read.from, None);
    assert_eq!(read.before_head, marker.before_head);
    assert_eq!(read.before_refs, marker.before_refs);
    assert_eq!(read.index, marker.index);
    assert_eq!(read.rescue, marker.rescue);
    assert_eq!(read.exported, marker.exported);
    assert_eq!(read.operation_cursor, Some(17));

    let empty = Marker {
        index: Some(PendingIndex {
            stage: PendingStage::Reset,
            target: Some(ResetTarget::Empty),
            sparse: vec![],
            staged: None,
        }),
        exported: None,
        ..marker.clone()
    };
    write_marker(&scratch.fixture.repo, &empty).unwrap();
    let read = parse_marker(&scratch.fixture.repo, ObjectFormat::Sha1).unwrap();
    assert_eq!(read.index, empty.index);
    assert_eq!(read.exported, None);

    let path = marker_path(&scratch.fixture.repo);
    let text = fs::read_to_string(&path).unwrap();
    let legacy: String = text
        .lines()
        .filter(|line| {
            !line.starts_with("workspace = ")
                && !line.starts_with("before-head = ")
                && !line.starts_with("before-ref = ")
                && !line.starts_with("rescue-tree = ")
        })
        .map(|line| format!("{line}\n"))
        .collect();
    fs::write(&path, legacy).unwrap();
    let read = parse_marker(&scratch.fixture.repo, ObjectFormat::Sha1).unwrap();
    assert_eq!(
        read.workspace, None,
        "legacy markers without workspace still parse"
    );
    assert_eq!(read.before_head, None, "legacy markers still parse");
    assert_eq!(read.before_refs, None);
    assert_eq!(
        read.rescue
            .as_ref()
            .and_then(|rescue| rescue.staged_tree.as_ref()),
        None
    );
    fs::write(&path, &text).unwrap();

    let path = marker_path(&scratch.fixture.repo);
    let mut bytes = fs::read(&path).unwrap();
    bytes.extend_from_slice(b"surprise = no\n");
    fs::write(&path, bytes).unwrap();
    assert!(parse_marker(&scratch.fixture.repo, ObjectFormat::Sha1).is_err());
}

#[test]
fn ref_only_interference_keeps_the_exported_head_in_the_baseline() {
    let before = GitId::new(ObjectFormat::Sha1, &[1; 20]).unwrap();
    let exported = GitId::new(ObjectFormat::Sha1, &[2; 20]).unwrap();
    let topic_before = GitId::new(ObjectFormat::Sha1, &[3; 20]).unwrap();
    let topic_now = GitId::new(ObjectFormat::Sha1, &[4; 20]).unwrap();
    let topic = b"refs/heads/topic".to_vec();
    let source = GitState {
        head: HeadState::Detached(before),
        head_commit: None,
        refs: BTreeMap::from([(topic.clone(), topic_before.clone())]),
        raw_tag_oids: BTreeMap::new(),
        skipped_non_commit_tags: Vec::new(),
    };
    let actual = GitState {
        head: HeadState::Detached(exported),
        head_commit: None,
        refs: BTreeMap::from([(topic.clone(), topic_now)]),
        raw_tag_oids: BTreeMap::new(),
        skipped_non_commit_tags: Vec::new(),
    };
    let interference = Interference {
        refs: BTreeSet::from([topic.clone()]),
        head: false,
    };

    let logical = logical_sync_state(Some(&source), &actual, &interference);

    assert_eq!(logical.head, actual.head);
    assert_eq!(logical.refs.get(&topic), Some(&topic_before));
}

#[test]
fn head_interference_rolls_back_an_attached_head_with_its_ref() {
    let before = GitId::new(ObjectFormat::Sha1, &[1; 20]).unwrap();
    let exported = GitId::new(ObjectFormat::Sha1, &[2; 20]).unwrap();
    let main = b"refs/heads/main".to_vec();
    let source = GitState {
        head: HeadState::Attached(main.clone()),
        head_commit: None,
        refs: BTreeMap::from([(main.clone(), before.clone())]),
        raw_tag_oids: BTreeMap::new(),
        skipped_non_commit_tags: Vec::new(),
    };
    let actual = GitState {
        head: HeadState::Detached(before.clone()),
        head_commit: None,
        refs: BTreeMap::from([(main.clone(), exported)]),
        raw_tag_oids: BTreeMap::new(),
        skipped_non_commit_tags: Vec::new(),
    };
    let interference = Interference {
        refs: BTreeSet::new(),
        head: true,
    };

    let logical = logical_sync_state(Some(&source), &actual, &interference);

    assert_eq!(logical.head, HeadState::Attached(main.clone()));
    assert_eq!(logical.refs.get(&main), Some(&before));
}

#[test]
fn marker_parser_rejects_structurally_inconsistent_files() {
    let scratch = Scratch::new();
    let repo = &scratch.fixture.repo;
    let object = ObjectId::of_encoded(repo.config().hash, b"marker object");
    let git_id = GitId::new(ObjectFormat::Sha1, &[7; 20]).unwrap();
    let marker = Marker {
        workspace: Some(repo.workspace_name().to_owned()),
        sync: object.clone(),
        from: Some(object.clone()),
        before_head: Some(HeadState::Attached(b"refs/heads/main".to_vec())),
        before_head_commit: Some(Some(git_id.clone())),
        before_refs: Some(BTreeMap::from([(
            b"refs/heads/main".to_vec(),
            Some(git_id.clone()),
        )])),
        index: Some(PendingIndex {
            stage: PendingStage::Reset,
            target: Some(ResetTarget::Commit(git_id.clone())),
            sparse: vec![b"dir/file".to_vec()],
            staged: Some(git_id.clone()),
        }),
        rescue: Some(MarkerRescue {
            revision: object,
            staged_tree: Some(git_id),
        }),
        exported: None,
        operation_cursor: None,
    };
    write_marker(repo, &marker).unwrap();
    let path = marker_path(repo);
    let valid = fs::read_to_string(&path).unwrap();

    assert_marker_rejected(repo, b"\xff", "export marker is not UTF-8");
    assert_marker_rejected(
        repo,
        valid
            .replacen("workspace = default\n", "workspace = other-ws\n", 1)
            .as_bytes(),
        "export marker belongs to a different workspace",
    );
    assert_marker_rejected(
        repo,
        valid
            .replacen("workspace = default\n", "workspace = \n", 1)
            .as_bytes(),
        "malformed export marker workspace",
    );
    assert_marker_rejected(
        repo,
        format!("{valid}workspace = default\n").as_bytes(),
        "unknown or repeated export marker key",
    );
    assert_marker_rejected(
        repo,
        format!("{valid}broken\n").as_bytes(),
        "malformed export marker line",
    );

    let duplicate_ref = format!(
        "{valid}before-ref = {} {}\n",
        hex::encode(b"refs/heads/main"),
        hex::encode([7; 20])
    );
    assert_marker_rejected(repo, duplicate_ref.as_bytes(), "repeated export marker ref");

    let without_before_head = remove_marker_line(&valid, "before-head = ");
    assert_marker_rejected(
        repo,
        without_before_head.as_bytes(),
        "export marker has before-ref without before-head",
    );

    let without_rescue = remove_marker_line(&valid, "rescue = ");
    assert_marker_rejected(
        repo,
        without_rescue.as_bytes(),
        "export marker has rescue-tree without rescue",
    );

    let without_index_pending = remove_marker_line(&valid, "index = pending");
    assert_marker_rejected(
        repo,
        without_index_pending.as_bytes(),
        "export marker has index state without pending",
    );

    let without_stage = remove_marker_line(&valid, "index-stage = ");
    assert_marker_rejected(repo, without_stage.as_bytes(), "pending index has no stage");

    let without_head = remove_marker_line(&valid, "index-head = ");
    assert_marker_rejected(
        repo,
        without_head.as_bytes(),
        "pending index reset has no head",
    );
    let capture_without_head = without_head.replace("index-stage = reset", "index-stage = capture");
    assert_marker_rejected(
        repo,
        capture_without_head.as_bytes(),
        "pending index reset has no head",
    );

    let without_sync = remove_marker_line(&valid, "sync = ");
    assert_marker_rejected(
        repo,
        without_sync.as_bytes(),
        "export marker has no sync record",
    );
    let without_from = remove_marker_line(&valid, "from = ");
    assert_marker_rejected(
        repo,
        without_from.as_bytes(),
        "export marker has no from record",
    );

    let wrong_length = valid.replacen(&hex::encode([7; 20]), "0123", 1);
    assert_marker_rejected(repo, wrong_length.as_bytes(), "export marker Git ID length");

    let empty_ref = valid.replacen(
        &format!("before-ref = {} ", hex::encode(b"refs/heads/main")),
        "before-ref =  ",
        1,
    );
    assert_marker_rejected(
        repo,
        empty_ref.as_bytes(),
        "malformed export marker ref name",
    );
}

#[test]
fn a_ref_moved_before_the_transaction_is_imported_and_the_retry_succeeds() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();
    scratch.save_empty(2);
    let raced = install_race_commits(&scratch, 1);

    scratch.export().unwrap();
    fault::clear();

    let raced = raced.lock().unwrap().clone();
    assert_eq!(raced.len(), 1);
    assert_eq!(
        String::from_utf8(scratch.git(&["rev-parse", "refs/ord/parked/main/1"]))
            .unwrap()
            .trim(),
        raced[0]
    );
    assert_ne!(scratch.main().as_deref(), Some(raced[0].as_str()));
    assert_eq!(scratch.export_operations(), 2);
}

#[test]
fn successful_ref_transaction_with_detached_head_interference_parks_and_restores() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();
    scratch.save_empty(2);
    let before_view: View = load(
        &scratch.fixture.repo,
        scratch.fixture.idx.current_view().unwrap(),
    )
    .unwrap();
    let before_working_copy = before_view.working_copy.clone();

    let root = scratch.fixture.repo.root().to_path_buf();
    let detached = Arc::new(Mutex::new(String::new()));
    let seen = detached.clone();
    fault::set(move |point| {
        if *point == fault::Point::BeforeRefsTransaction && seen.lock().unwrap().is_empty() {
            let commit = detach_head_on_unbranched_commit_in(
                &root,
                "detached HEAD during successful ref transaction",
            );
            *seen.lock().unwrap() = commit;
        }
        false
    });
    scratch.export().unwrap();
    fault::clear();
    let detached = detached.lock().unwrap().clone();
    assert!(!detached.is_empty(), "the HEAD race was injected");

    let after_view: View = load(
        &scratch.fixture.repo,
        scratch.fixture.idx.current_view().unwrap(),
    )
    .unwrap();
    assert_eq!(
        after_view.working_copy, before_working_copy,
        "the Repository's Working_Copy_Change must win the HEAD drift"
    );
    assert!(
        after_view.branch(b"parked:HEAD:1").is_some(),
        "the injected detached HEAD commit must be parked"
    );

    scratch.export().unwrap();
    assert_eq!(scratch.git(&["symbolic-ref", "HEAD"]), b"refs/heads/main\n");
    assert_eq!(
        String::from_utf8(scratch.git(&["rev-parse", "refs/ord/parked/HEAD/1"]))
            .unwrap()
            .trim(),
        detached
    );
}

#[test]
fn successful_ref_transaction_detaching_at_an_abandoned_tip_parks_it() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();
    scratch.save_empty(2);
    scratch.export().unwrap();
    let save_two = scratch
        .fixture
        .idx
        .ops()
        .iter()
        .rev()
        .find(|op| op.op_type == op_type::SAVE)
        .unwrap()
        .op_id
        .clone();
    undo(&mut scratch.fixture, &save_two);

    let root = scratch.fixture.repo.root().to_path_buf();
    let detached = Arc::new(Mutex::new(String::new()));
    let seen = detached.clone();
    fault::set(move |point| {
        if *point == fault::Point::BeforeRefsTransaction && seen.lock().unwrap().is_empty() {
            *seen.lock().unwrap() = detach_head_in(&root);
        }
        false
    });
    scratch.export().unwrap();
    fault::clear();
    let detached = detached.lock().unwrap().clone();
    assert!(!detached.is_empty(), "the HEAD race was injected");

    let view: View = load(
        &scratch.fixture.repo,
        scratch.fixture.idx.current_view().unwrap(),
    )
    .unwrap();
    assert!(
        view.branch(b"parked:HEAD:1").is_some(),
        "detaching onto the abandoned tip must preserve it as a parked HEAD commit"
    );

    scratch.export().unwrap();
    assert_eq!(
        String::from_utf8(scratch.git(&["rev-parse", "refs/ord/parked/HEAD/1"]))
            .unwrap()
            .trim(),
        detached
    );
}

#[test]
fn a_branch_deletion_survives_export_retry() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();
    scratch.git(&["branch", "topic"]);
    pqvcs_cli_git::git::import::import(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
    )
    .unwrap();
    let import_op = scratch
        .fixture
        .idx
        .ops()
        .iter()
        .rev()
        .find(|op| op.op_type == op_type::GIT_IMPORT)
        .unwrap()
        .op_id
        .clone();
    undo(&mut scratch.fixture, &import_op);

    let root = scratch.fixture.repo.root().to_path_buf();
    let moved = Arc::new(Mutex::new(String::new()));
    let seen = moved.clone();
    fault::set(move |point| {
        if *point == fault::Point::BeforeRefsTransaction && seen.lock().unwrap().is_empty() {
            let commit = commit_on_ref_in(&root, "refs/heads/topic", "topic moved during deletion");
            *seen.lock().unwrap() = commit;
        }
        false
    });
    scratch.export().unwrap();
    fault::clear();
    let raced = moved.lock().unwrap().clone();
    assert!(!raced.is_empty(), "the transaction race was injected");

    let topic = real_git(
        scratch.fixture.repo.root(),
        &["rev-parse", "--verify", "-q", "refs/heads/topic"],
    );
    assert!(
        !topic.status.success(),
        "the retried export must still delete refs/heads/topic: {topic:?}"
    );
    assert_eq!(
        String::from_utf8(scratch.git(&["rev-parse", "refs/ord/parked/topic/1"]))
            .unwrap()
            .trim(),
        raced
    );
}

#[test]
fn carried_branch_deletion_is_deferred_during_cherry_pick() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();
    scratch.git(&["branch", "topic"]);
    pqvcs_cli_git::git::import::import(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
    )
    .unwrap();
    let import_op = scratch
        .fixture
        .idx
        .ops()
        .iter()
        .rev()
        .find(|op| op.op_type == op_type::GIT_IMPORT)
        .unwrap()
        .op_id
        .clone();
    undo(&mut scratch.fixture, &import_op);
    scratch.git(&["checkout", "-q", "topic"]);

    let root = scratch.fixture.repo.root().to_path_buf();
    let moved = Arc::new(Mutex::new(String::new()));
    let seen = moved.clone();
    fault::set(move |point| {
        if *point == fault::Point::BeforeRefsTransaction && seen.lock().unwrap().is_empty() {
            let commit = commit_on_ref_in(&root, "refs/heads/topic", "first cherry-pick");
            fs::write(
                root.join(".git").join("CHERRY_PICK_HEAD"),
                format!("{commit}\n"),
            )
            .unwrap();
            *seen.lock().unwrap() = commit;
        }
        false
    });
    scratch.export().unwrap();
    fault::clear();
    let raced = moved.lock().unwrap().clone();
    assert!(!raced.is_empty(), "the cherry-pick race was injected");

    assert_eq!(
        String::from_utf8(scratch.git(&["rev-parse", "refs/heads/topic"]))
            .unwrap()
            .trim(),
        raced,
        "the carried deletion must be deferred while the cherry-pick is in progress"
    );
    assert_eq!(
        String::from_utf8(scratch.git(&["rev-parse", "refs/ord/parked/topic/1"]))
            .unwrap()
            .trim(),
        raced
    );
}

#[test]
fn failed_export_recovery_replays_and_preserves_branch_deletions() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();
    scratch.git(&["branch", "topic"]);
    scratch.git(&["branch", "obsolete"]);
    pqvcs_cli_git::git::import::import(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
    )
    .unwrap();
    let import_op = scratch
        .fixture
        .idx
        .ops()
        .iter()
        .rev()
        .find(|op| op.op_type == op_type::GIT_IMPORT)
        .unwrap()
        .op_id
        .clone();
    undo(&mut scratch.fixture, &import_op);

    let root = scratch.fixture.repo.root().to_path_buf();
    let moves = Arc::new(Mutex::new(0usize));
    let seen = moves.clone();
    fault::set(move |point| {
        if *point != fault::Point::BeforeRefsTransaction {
            return false;
        }
        let mut moves = seen.lock().unwrap();
        if *moves < 4 {
            let message = format!("topic busy {}", *moves);
            commit_on_ref_in(&root, "refs/heads/topic", &message);
            *moves = moves.saturating_add(1);
        }
        false
    });
    let error = scratch.export().unwrap_err();
    fault::clear();
    assert!(matches!(error, CliError::GitBusy), "{error:?}");
    assert_eq!(*moves.lock().unwrap(), 4);
    assert!(marker_path(&scratch.fixture.repo).exists());

    scratch.resume().unwrap();
    let obsolete = real_git(
        scratch.fixture.repo.root(),
        &["rev-parse", "--verify", "-q", "refs/heads/obsolete"],
    );
    assert!(
        !obsolete.status.success(),
        "recovery must replay the unmoved deletion after retry exhaustion: {obsolete:?}"
    );

    let (idx, _) = OpIndex::open(&scratch.fixture.repo).unwrap();
    scratch.fixture.idx = idx;
    scratch.export().unwrap();
    for git_ref in ["refs/heads/obsolete", "refs/heads/topic"] {
        let present = real_git(
            scratch.fixture.repo.root(),
            &["rev-parse", "--verify", "-q", git_ref],
        );
        assert!(
            !present.status.success(),
            "pending deletion intent must survive retry exhaustion for {git_ref}: {present:?}"
        );
    }
    assert!(
        real_git(
            scratch.fixture.repo.root(),
            &["rev-parse", "--verify", "-q", "refs/ord/parked/topic/1"],
        )
        .status
        .success(),
        "the interfered topic commits remain preserved on their parked ref"
    );
}

#[test]
fn recovery_after_operation_recorded_keeps_a_recreated_deleted_branch() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();
    scratch.git(&["branch", "topic"]);
    let original_tip = String::from_utf8(scratch.git(&["rev-parse", "refs/heads/topic"]))
        .unwrap()
        .trim()
        .to_owned();
    pqvcs_cli_git::git::import::import(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
    )
    .unwrap();
    let import_op = scratch
        .fixture
        .idx
        .ops()
        .iter()
        .rev()
        .find(|op| op.op_type == op_type::GIT_IMPORT)
        .unwrap()
        .op_id
        .clone();
    undo(&mut scratch.fixture, &import_op);

    fault::set(|point| matches!(point, fault::Point::OperationRecorded));
    assert!(scratch.export().is_err());
    fault::clear();
    let deleted = real_git(
        scratch.fixture.repo.root(),
        &["rev-parse", "--verify", "-q", "refs/heads/topic"],
    );
    assert!(
        !deleted.status.success(),
        "the interrupted export should already have deleted topic: {deleted:?}"
    );
    scratch.git(&["update-ref", "refs/heads/topic", &original_tip]);

    scratch.resume().unwrap();

    let topic = real_git(
        scratch.fixture.repo.root(),
        &["rev-parse", "--verify", "-q", "refs/heads/topic"],
    );
    assert!(
        topic.status.success(),
        "recovery must not delete a branch Git recreated after the export operation: {topic:?}"
    );
    assert_eq!(
        String::from_utf8(topic.stdout).unwrap().trim(),
        original_tip
    );
}

#[test]
fn recovery_appends_a_repeated_ref_only_export_record() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();
    let topic_tip = String::from_utf8(scratch.git(&["rev-parse", "refs/heads/main"]))
        .unwrap()
        .trim()
        .to_owned();

    scratch.git(&["branch", "topic"]);
    import_and_undo(&mut scratch);
    scratch.export().unwrap();
    let exports_after_first_delete = scratch.export_operations();

    scratch.git(&["update-ref", "refs/heads/topic", &topic_tip]);
    import_and_undo(&mut scratch);
    fault::set(|point| matches!(point, fault::Point::IndexDone));
    assert!(scratch.export().is_err());
    fault::clear();
    assert!(marker_path(&scratch.fixture.repo).exists());
    assert_eq!(scratch.export_operations(), exports_after_first_delete);

    scratch.resume().unwrap();

    assert_eq!(
        scratch.export_operations(),
        exports_after_first_delete.saturating_add(1),
        "recovery must append the repeated export even when an older export names the same state"
    );
    assert!(!marker_path(&scratch.fixture.repo).exists());
}

#[test]
fn recovery_after_operation_recorded_advances_a_branch_between_pending_index_retries() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();
    scratch.save_empty(2);
    let lock = scratch.git_dir().join("index.lock");
    fs::write(&lock, b"").unwrap();
    fault::set(|point| matches!(point, fault::Point::OperationRecorded));
    assert!(scratch.export().is_err());
    fault::clear();
    let marker = parse_marker(&scratch.fixture.repo, ObjectFormat::Sha1).unwrap();
    assert!(marker.index.is_some(), "the locked index stays pending");
    assert!(marker.exported.is_none());
    assert_eq!(scratch.export_operations(), 2);

    scratch.git(&["branch", "topic"]);
    commit_on_ref(
        &scratch,
        "refs/heads/topic",
        "topic first pending recovery edit",
    );
    scratch.resume().unwrap();
    assert!(marker_path(&scratch.fixture.repo).exists());

    let second = commit_on_ref(
        &scratch,
        "refs/heads/topic",
        "topic second pending recovery edit",
    );
    fs::remove_file(&lock).unwrap();
    scratch.resume().unwrap();
    let (idx, _) = OpIndex::open(&scratch.fixture.repo).unwrap();
    scratch.fixture.idx = idx;
    scratch.export().unwrap();

    assert_eq!(
        String::from_utf8(scratch.git(&["rev-parse", "refs/heads/topic"]))
            .unwrap()
            .trim(),
        second,
        "recovery must advance the branch it already imported, not roll it back"
    );
    let parked = real_git(
        scratch.fixture.repo.root(),
        &["rev-parse", "--verify", "-q", "refs/ord/parked/topic/1"],
    );
    assert!(
        !parked.status.success(),
        "the repeated recovery must not park the branch's next Git tip: {parked:?}"
    );
    assert!(!marker_path(&scratch.fixture.repo).exists());
}

#[test]
fn recovery_after_operation_recorded_imports_interference_exactly_once() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();
    scratch.save_empty(2);
    let root = scratch.fixture.repo.root().to_path_buf();
    let moved = Arc::new(Mutex::new(String::new()));
    let seen = moved.clone();
    fault::set(move |point| match point {
        fault::Point::IndexDone => {
            if seen.lock().unwrap().is_empty() {
                let commit =
                    commit_on_ref_in(&root, "refs/heads/main", "interference after transaction");
                *seen.lock().unwrap() = commit;
            }
            false
        }
        fault::Point::OperationRecorded => true,
        _ => false,
    });
    assert!(scratch.export().is_err());
    fault::clear();
    let raced = moved.lock().unwrap().clone();
    assert!(!raced.is_empty(), "the interference commit was injected");

    scratch.resume().unwrap();
    let (idx, _) = OpIndex::open(&scratch.fixture.repo).unwrap();
    scratch.fixture.idx = idx;
    scratch.export().unwrap();

    assert_eq!(
        String::from_utf8(scratch.git(&["rev-parse", "refs/ord/parked/main/1"]))
            .unwrap()
            .trim(),
        raced
    );
    let view_id = scratch.fixture.idx.current_view().unwrap();
    let view = View::decode(&scratch.fixture.repo.store().get(view_id).unwrap()).unwrap();
    let parked = view
        .branches()
        .iter()
        .filter(|(name, _)| name.starts_with(b"parked:main:"))
        .count();
    assert_eq!(
        parked, 1,
        "recovery must park the interference exactly once"
    );
}
