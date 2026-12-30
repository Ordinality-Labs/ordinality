use super::{
    assert_main_head_at, fault, fs, interrupt_export_at, load, marker_path, op_type, parse_marker,
    planned_main_commit, real_git, record, rescue_operations, store, store_file, sync_ref_map,
    ChunkerParams, EntryKind, GitSyncRecord, ObjectFormat, ObjectId, PendingStage, Scratch, Tree,
    TreeEntry, View,
};

fn save_two_dir_tree(scratch: &mut Scratch, tag: u8, a_data: &[u8], b_data: &[u8]) -> ObjectId {
    let repo = &scratch.fixture.repo;
    let a_blob = store_file(
        repo.store(),
        repo.config().hash,
        a_data,
        &ChunkerParams::default(),
    )
    .unwrap();
    let b_blob = store_file(
        repo.store(),
        repo.config().hash,
        b_data,
        &ChunkerParams::default(),
    )
    .unwrap();
    let dir1 = store(
        repo,
        &Tree::new(vec![TreeEntry {
            name: b"a.txt".to_vec(),
            kind: EntryKind::File,
            target: a_blob,
        }])
        .unwrap(),
    )
    .unwrap();
    let dir2 = store(
        repo,
        &Tree::new(vec![TreeEntry {
            name: b"b.txt".to_vec(),
            kind: EntryKind::File,
            target: b_blob,
        }])
        .unwrap(),
    )
    .unwrap();
    let root = Tree::new(vec![
        TreeEntry {
            name: b"dir1".to_vec(),
            kind: EntryKind::Directory,
            target: dir1,
        },
        TreeEntry {
            name: b"dir2".to_vec(),
            kind: EntryKind::Directory,
            target: dir2,
        },
    ])
    .unwrap();
    scratch.save_tree(tag, &root)
}

#[test]
fn recorded_pending_reset_survives_resume_and_export_during_bisect() {
    let mut scratch = Scratch::new();
    save_two_dir_tree(&mut scratch, 1, b"a1\n", b"b1\n");
    scratch.export().unwrap();

    let root = scratch.fixture.repo.root().to_path_buf();
    let sparse = real_git(&root, &["sparse-checkout", "set", "dir1"]);
    if !sparse.status.success() {
        return;
    }
    let before_marks = String::from_utf8(scratch.git(&["ls-files", "-t"])).unwrap();
    assert!(
        before_marks.contains("S dir2/b.txt"),
        "expected sparse skip-worktree mark before export: {before_marks}"
    );

    save_two_dir_tree(&mut scratch, 2, b"a2\n", b"b1\n");
    fs::write(root.join("staged.txt"), b"staged\n").unwrap();
    scratch.git(&["add", "staged.txt"]);

    let lock = scratch.git_dir().join("index.lock");
    let hook_lock = lock.clone();
    fault::set(move |point| {
        if matches!(point, fault::Point::IndexCaptured) {
            fs::write(&hook_lock, b"").unwrap();
        }
        false
    });
    let exported = scratch.export();
    fault::clear();
    exported.unwrap();
    fs::remove_file(&lock).unwrap();

    let marker_before = parse_marker(&scratch.fixture.repo, ObjectFormat::Sha1).unwrap();
    let pending_before = marker_before
        .index
        .as_ref()
        .expect("recorded pending reset marker");
    assert!(marker_before.exported.is_some());
    assert_eq!(pending_before.stage, PendingStage::Reset);
    assert!(
        pending_before.sparse.iter().any(|p| p == b"dir2/b.txt"),
        "captured sparse paths missing: {:?}",
        pending_before.sparse
    );
    assert!(pending_before.staged.is_some());
    assert!(marker_before.rescue.is_some());
    let exports_before = scratch.export_operations();
    let rescues_before = rescue_operations(&scratch).len();
    assert_eq!(rescues_before, 1);

    let bisect = scratch.git_dir().join("BISECT_LOG");
    fs::write(&bisect, b"").unwrap();

    scratch.resume().unwrap();
    scratch.export().unwrap();

    let marker_after = parse_marker(&scratch.fixture.repo, ObjectFormat::Sha1).unwrap();
    assert_eq!(marker_after.index, marker_before.index);
    assert_eq!(marker_after.rescue, marker_before.rescue);
    assert_eq!(marker_after.exported, marker_before.exported);
    assert_eq!(
        scratch.export_operations(),
        exports_before,
        "deferred export during bisect must not append a GIT_EXPORT operation"
    );
    assert_eq!(
        rescue_operations(&scratch).len(),
        rescues_before,
        "deferred export during bisect must not duplicate RESCUE"
    );

    fs::remove_file(&bisect).unwrap();
    scratch.resume().unwrap();

    let head_tree = scratch.git(&["rev-parse", "HEAD^{tree}"]);
    assert_eq!(scratch.git(&["write-tree"]), head_tree);
    let after_marks = String::from_utf8(scratch.git(&["ls-files", "-t"])).unwrap();
    assert!(
        after_marks.contains("S dir2/b.txt"),
        "captured sparse skip-worktree mark must survive after bisect ends: {after_marks}"
    );
    assert_eq!(
        rescue_operations(&scratch).len(),
        rescues_before,
        "resuming after bisect must not duplicate RESCUE"
    );
    assert!(!marker_path(&scratch.fixture.repo).exists());
}

#[test]
fn unrecorded_refs_written_marker_survives_resume_and_export_during_merge() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();
    let before = scratch.main().unwrap();
    scratch.save_empty(2);
    fault::set(|point| matches!(point, fault::Point::RefsWritten));
    let interrupted = scratch.export();
    fault::clear();
    assert!(interrupted.is_err());

    let marker_before = parse_marker(&scratch.fixture.repo, ObjectFormat::Sha1).unwrap();
    assert!(marker_before.exported.is_none());
    assert!(marker_before.before_head.is_some());
    assert!(marker_before.before_refs.is_some());
    assert!(marker_before.operation_cursor.is_some());
    let exports_before = scratch.export_operations();

    let merge_head = scratch.git_dir().join("MERGE_HEAD");
    fs::write(&merge_head, format!("{before}\n")).unwrap();

    scratch.resume().unwrap();
    scratch.export().unwrap();

    let marker_after = parse_marker(&scratch.fixture.repo, ObjectFormat::Sha1).unwrap();
    assert_eq!(marker_after.sync, marker_before.sync);
    assert_eq!(marker_after.before_head, marker_before.before_head);
    assert_eq!(marker_after.before_refs, marker_before.before_refs);
    assert_eq!(
        marker_after.operation_cursor,
        marker_before.operation_cursor
    );
    assert!(marker_after.exported.is_none());
    assert_eq!(
        scratch.export_operations(),
        exports_before,
        "deferred export during merge must not append a GIT_EXPORT operation"
    );

    fs::remove_file(&merge_head).unwrap();
    scratch.resume().unwrap();
    assert!(!marker_path(&scratch.fixture.repo).exists());
    assert_eq!(scratch.export_operations(), exports_before + 1);
}

#[test]
fn superseding_lock_deferred_marker_carries_forward_index_and_rescue() {
    let mut scratch = Scratch::new();
    save_two_dir_tree(&mut scratch, 1, b"a1\n", b"b1\n");
    scratch.export().unwrap();

    let root = scratch.fixture.repo.root().to_path_buf();
    let sparse = real_git(&root, &["sparse-checkout", "set", "dir1"]);
    if !sparse.status.success() {
        return;
    }

    save_two_dir_tree(&mut scratch, 2, b"a2\n", b"b1\n");
    fs::write(root.join("staged.txt"), b"staged\n").unwrap();
    scratch.git(&["add", "staged.txt"]);

    let lock = scratch.git_dir().join("index.lock");
    let hook_lock = lock.clone();
    fault::set(move |point| {
        if matches!(point, fault::Point::IndexCaptured) {
            fs::write(&hook_lock, b"").unwrap();
        }
        false
    });
    let exported = scratch.export();
    fault::clear();
    exported.unwrap();
    fs::remove_file(&lock).unwrap();

    let marker_before = parse_marker(&scratch.fixture.repo, ObjectFormat::Sha1).unwrap();
    let pending_before = marker_before.index.as_ref().expect("pending reset marker");
    assert_eq!(pending_before.stage, PendingStage::Reset);
    assert!(pending_before.sparse.iter().any(|p| p == b"dir2/b.txt"));
    assert!(marker_before.rescue.is_some());
    let rescues_before = rescue_operations(&scratch).len();

    // Supersede the lock-deferred marker with a new export without calling resume first.
    save_two_dir_tree(&mut scratch, 3, b"a3\n", b"b1\n");
    scratch.export().unwrap();

    let head_tree = scratch.git(&["rev-parse", "HEAD^{tree}"]);
    assert_eq!(scratch.git(&["write-tree"]), head_tree);
    let after_marks = String::from_utf8(scratch.git(&["ls-files", "-t"])).unwrap();
    assert!(
        after_marks.contains("S dir2/b.txt"),
        "carried-forward sparse skip-worktree mark must survive superseding export: {after_marks}"
    );
    assert_eq!(
        rescue_operations(&scratch).len(),
        rescues_before,
        "carried-forward rescue must prevent duplicate RESCUE"
    );
    assert!(!marker_path(&scratch.fixture.repo).exists());
}

#[test]
fn export_once_coalesced_marker_is_durable_at_marker_written_fault_for_ref_only_export() {
    let mut scratch = Scratch::new();
    scratch.save_empty(1);
    scratch.export().unwrap();
    let main_commit = scratch.main().unwrap();
    let exports_before = scratch.export_operations();

    // Create a second branch pointing at the already-exported tip so export_once
    // stages no new Git loose objects (ref-only export).
    let view_id = scratch.fixture.idx.current_view().unwrap().clone();
    let current: View = load(&scratch.fixture.repo, &view_id).unwrap();
    let tip = current.branches()[0].1.clone();
    let mut branches = current.branches().to_vec();
    branches.push((b"topic".to_vec(), tip));
    let next_view = View::new(current.working_copy.clone(), branches).unwrap();
    record(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
        op_type::BRANCH,
        &next_view,
        &[],
        None,
    )
    .unwrap();

    interrupt_export_at(&mut scratch, fault::Point::MarkerWritten);

    let marker = parse_marker(&scratch.fixture.repo, ObjectFormat::Sha1).unwrap();
    assert!(marker.exported.is_none());
    assert!(marker.before_head.is_some());
    assert!(marker.before_head_commit.is_some());
    assert!(marker.before_refs.is_some());
    assert!(marker.operation_cursor.is_some());

    let planned: GitSyncRecord = load(&scratch.fixture.repo, &marker.sync).unwrap();
    let planned_refs = sync_ref_map(&planned);
    assert!(
        planned_refs.contains_key(b"refs/heads/topic".as_slice()),
        "planned sync record should include refs/heads/topic"
    );

    // MarkerWritten must fire before refs/HEAD/index are mutated.
    let topic_before = real_git(
        scratch.fixture.repo.root(),
        &["rev-parse", "--verify", "-q", "refs/heads/topic"],
    );
    assert!(
        !topic_before.status.success(),
        "refs/heads/topic must not be created before MarkerWritten"
    );
    assert_eq!(scratch.export_operations(), exports_before);

    scratch.resume().unwrap();
    assert!(!marker_path(&scratch.fixture.repo).exists());
    assert_eq!(scratch.export_operations(), exports_before + 1);
    let topic_after = String::from_utf8(scratch.git(&["rev-parse", "refs/heads/topic"]))
        .unwrap()
        .trim()
        .to_owned();
    assert_eq!(topic_after, main_commit);
}

#[test]
fn export_once_coalesced_marker_is_durable_at_marker_written_fault_with_new_objects() {
    let mut scratch = Scratch::new();
    scratch.save_file(1, b"a.txt", b"v1\n");
    scratch.export().unwrap();
    let before_main = scratch.main().unwrap();
    let exports_before = scratch.export_operations();

    scratch.save_file(2, b"a.txt", b"v2\n");
    interrupt_export_at(&mut scratch, fault::Point::MarkerWritten);

    let marker = parse_marker(&scratch.fixture.repo, ObjectFormat::Sha1).unwrap();
    assert!(marker.exported.is_none());
    assert!(marker.before_head.is_some());
    assert!(marker.before_head_commit.is_some());
    assert!(marker.before_refs.is_some());
    assert!(marker.operation_cursor.is_some());

    let planned: GitSyncRecord = load(&scratch.fixture.repo, &marker.sync).unwrap();
    assert!(
        !planned.commits.is_empty(),
        "planned sync record should reference newly exported commit record"
    );
    let planned_commit = planned_main_commit(&scratch);
    let planned_hex = hex::encode(planned_commit.bytes());
    let cat_type = String::from_utf8(scratch.git(&["cat-file", "-t", &planned_hex]))
        .unwrap()
        .trim()
        .to_owned();
    assert_eq!(
        cat_type, "commit",
        "Git loose commit object must be durable before MarkerWritten"
    );

    // Refs must remain at the previous commit until after MarkerWritten.
    assert_eq!(scratch.main().as_deref(), Some(before_main.as_str()));
    assert_eq!(scratch.export_operations(), exports_before);

    scratch.resume().unwrap();
    assert!(!marker_path(&scratch.fixture.repo).exists());
    assert_eq!(scratch.export_operations(), exports_before + 1);
    assert_main_head_at(&scratch, &planned_commit);
}
