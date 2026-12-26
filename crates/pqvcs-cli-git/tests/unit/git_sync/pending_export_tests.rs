use super::*;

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
