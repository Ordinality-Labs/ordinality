//! Byte-for-byte parity and object-read count tests for pruned dual-tree DIRC
//! index rebuilds.

use std::fs;
use std::time::{Duration, UNIX_EPOCH};

use pqvcs_kernel::git::ObjectFormat;

use super::{
    find_git, git_ok, head_id, head_tree, init_scratch, snapshot_index, ResetTarget, Scratch,
};
use pqvcs_cli_git::git::index::dirc;

fn commit_path_bytes(scratch: &Scratch, rel: &str, bytes: &[u8]) {
    let full = scratch.work.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(&full, bytes).unwrap();
    git_ok(scratch, &["add", rel]);
    git_ok(scratch, &["commit", "--quiet", "-m", rel]);
}

#[test]
fn pruned_dual_tree_rebuild_matches_full_rebuild_byte_for_byte() {
    let Some(scratch) = init_scratch("dirc-dual-tree-eq") else {
        return;
    };
    let Some(git) = find_git(&scratch) else {
        return;
    };

    // Seed with prefix-adjacent directory names and nested trees.
    commit_path_bytes(&scratch, "root.txt", b"root-v1\n");
    commit_path_bytes(&scratch, "dir-dash/a.txt", b"dash\n");
    commit_path_bytes(&scratch, "dir/sub/nested.txt", b"nested-v1\n");
    commit_path_bytes(&scratch, "dir/keep.txt", b"keep\n");
    commit_path_bytes(&scratch, "dir0/b.txt", b"digit\n");
    commit_path_bytes(&scratch, "sibling/one.txt", b"one\n");
    commit_path_bytes(&scratch, "sibling/two.txt", b"two\n");
    commit_path_bytes(&scratch, "to_delete/bye.txt", b"bye\n");
    commit_path_bytes(&scratch, "file_to_dir", b"was-a-file\n");
    commit_path_bytes(&scratch, "dir_to_file/inner.txt", b"was-a-dir\n");

    let assert_pruned_matches_full = |prior_head: &pqvcs_kernel::git::GitId,
                                      prior_tree: &pqvcs_kernel::git::GitId,
                                      target_head: &pqvcs_kernel::git::GitId,
                                      target_tree: &pqvcs_kernel::git::GitId,
                                      label: &str| {
        git_ok(
            &scratch,
            &["read-tree", "--reset", &hex::encode(prior_head.bytes())],
        );
        git_ok(&scratch, &["update-index", "-q", "--refresh"]);
        let expected = snapshot_index(&scratch.git_dir()).unwrap();
        let target = ResetTarget::Commit(target_head.clone());

        let mut pruned_cat = None;
        let pruned = dirc::build_replacement_index(
            &git,
            ObjectFormat::Sha1,
            &target,
            &expected,
            Some(prior_tree),
            Some(target_tree),
            &mut pruned_cat,
        )
        .unwrap_or_else(|| panic!("pruned rebuild failed for {label}"));

        let mut full_cat = None;
        let full = dirc::build_replacement_index(
            &git,
            ObjectFormat::Sha1,
            &target,
            &expected,
            None,
            Some(target_tree),
            &mut full_cat,
        )
        .unwrap_or_else(|| panic!("full rebuild failed for {label}"));

        assert_eq!(
            pruned, full,
            "pruned dual-tree DIRC bytes must equal full-walk bytes for {label}"
        );
    };

    // 1. Unchanged root tree skips all Git object reads and matches full walk.
    let h0 = head_id(&scratch);
    let t0 = head_tree(&scratch);
    #[cfg(debug_assertions)]
    let _ = dirc::take_dirc_object_read_count();
    assert_pruned_matches_full(&h0, &t0, &h0, &t0, "unchanged root tree");
    // Verify the pruned call itself performs 0 object reads on identical root.
    {
        let expected = snapshot_index(&scratch.git_dir()).unwrap();
        let target = ResetTarget::Commit(h0.clone());
        let mut cat = None;
        #[cfg(debug_assertions)]
        let _ = dirc::take_dirc_object_read_count();
        let _ = dirc::build_replacement_index(
            &git,
            ObjectFormat::Sha1,
            &target,
            &expected,
            Some(&t0),
            Some(&t0),
            &mut cat,
        )
        .expect("unchanged root fast path");
        #[cfg(debug_assertions)]
        assert_eq!(
            dirc::take_dirc_object_read_count(),
            0,
            "unchanged root tree must perform zero Git object reads"
        );
    }

    // 2. Single-file edit in a nested directory.
    commit_path_bytes(&scratch, "dir/sub/nested.txt", b"nested-v2\n");
    let h1 = head_id(&scratch);
    let t1 = head_tree(&scratch);
    assert_pruned_matches_full(&h0, &t0, &h1, &t1, "single-file edit");

    // 3. File addition and directory deletion.
    fs::remove_dir_all(scratch.work.join("to_delete")).unwrap();
    git_ok(&scratch, &["rm", "-q", "-r", "to_delete"]);
    commit_path_bytes(&scratch, "added_dir/new.txt", b"added\n");
    let h2 = head_id(&scratch);
    let t2 = head_tree(&scratch);
    assert_pruned_matches_full(&h1, &t1, &h2, &t2, "addition and deletion");

    // 4. File rename across directories.
    git_ok(&scratch, &["mv", "sibling/one.txt", "dir0/renamed.txt"]);
    git_ok(&scratch, &["commit", "--quiet", "-m", "rename"]);
    let h3 = head_id(&scratch);
    let t3 = head_tree(&scratch);
    assert_pruned_matches_full(&h2, &t2, &h3, &t3, "cross-dir rename");

    // 5. Mode change (100644 -> 100755) on Unix.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let path = scratch.work.join("root.txt");
        let mut perms = fs::metadata(&path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&path, perms).unwrap();
        git_ok(&scratch, &["add", "root.txt"]);
        git_ok(&scratch, &["commit", "--quiet", "-m", "chmod 755"]);
        let h_mode = head_id(&scratch);
        let t_mode = head_tree(&scratch);
        assert_pruned_matches_full(&h3, &t3, &h_mode, &t_mode, "mode change");
    }
    let h_pre_replace = head_id(&scratch);
    let t_pre_replace = head_tree(&scratch);

    // 6. File-to-directory and directory-to-file replacements.
    fs::remove_file(scratch.work.join("file_to_dir")).unwrap();
    fs::create_dir_all(scratch.work.join("file_to_dir")).unwrap();
    fs::write(scratch.work.join("file_to_dir/child.txt"), b"now-a-dir\n").unwrap();
    fs::remove_dir_all(scratch.work.join("dir_to_file")).unwrap();
    fs::write(scratch.work.join("dir_to_file"), b"now-a-file\n").unwrap();
    git_ok(&scratch, &["add", "-A"]);
    git_ok(&scratch, &["commit", "--quiet", "-m", "dir-file-swap"]);
    let h_replace = head_id(&scratch);
    let t_replace = head_tree(&scratch);
    assert_pruned_matches_full(
        &h_pre_replace,
        &t_pre_replace,
        &h_replace,
        &t_replace,
        "file-to-dir and dir-to-file replacement",
    );

    // 7. Non-clean flags (assume-valid / skip-worktree) in an unchanged subtree
    // must not blindly reuse cached stat metadata.
    git_ok(
        &scratch,
        &["read-tree", "--reset", &hex::encode(h_pre_replace.bytes())],
    );
    git_ok(&scratch, &["update-index", "-q", "--refresh"]);
    git_ok(
        &scratch,
        &["update-index", "--assume-unchanged", "dir-dash/a.txt"],
    );
    let expected_flagged = snapshot_index(&scratch.git_dir()).unwrap();
    let target = ResetTarget::Commit(h_replace.clone());
    let mut pruned_cat = None;
    let pruned_flagged = dirc::build_replacement_index(
        &git,
        ObjectFormat::Sha1,
        &target,
        &expected_flagged,
        Some(&t_pre_replace),
        Some(&t_replace),
        &mut pruned_cat,
    )
    .expect("pruned rebuild with assume-valid");
    let mut full_cat = None;
    let full_flagged = dirc::build_replacement_index(
        &git,
        ObjectFormat::Sha1,
        &target,
        &expected_flagged,
        None,
        Some(&t_replace),
        &mut full_cat,
    )
    .expect("full rebuild with assume-valid");
    assert_eq!(
        pruned_flagged, full_flagged,
        "non-clean flags in unchanged subtree must produce identical DIRC bytes to full walk"
    );
    let parsed_flagged = dirc::parse_dirc(ObjectFormat::Sha1, &pruned_flagged).unwrap();
    let flagged_entry = parsed_flagged
        .entries
        .iter()
        .find(|e| e.path.as_ref() == b"dir-dash/a.txt")
        .expect("dir-dash/a.txt entry present");
    assert_eq!(
        flagged_entry.stat,
        dirc::StatFields::default(),
        "assume-valid entry stat metadata must be zeroed rather than blindly reused"
    );

    // 8. `skip-worktree` flag in an unchanged subtree must also zero stat metadata
    // and match full-walk DIRC bytes byte-for-byte.
    git_ok(
        &scratch,
        &["read-tree", "--reset", &hex::encode(h_pre_replace.bytes())],
    );
    git_ok(&scratch, &["update-index", "-q", "--refresh"]);
    git_ok(
        &scratch,
        &["update-index", "--skip-worktree", "dir-dash/a.txt"],
    );
    let expected_skip = snapshot_index(&scratch.git_dir()).unwrap();
    let mut pruned_cat = None;
    let pruned_skip = dirc::build_replacement_index(
        &git,
        ObjectFormat::Sha1,
        &target,
        &expected_skip,
        Some(&t_pre_replace),
        Some(&t_replace),
        &mut pruned_cat,
    )
    .expect("pruned rebuild with skip-worktree");
    let mut full_cat = None;
    let full_skip = dirc::build_replacement_index(
        &git,
        ObjectFormat::Sha1,
        &target,
        &expected_skip,
        None,
        Some(&t_replace),
        &mut full_cat,
    )
    .expect("full rebuild with skip-worktree");
    assert_eq!(
        pruned_skip, full_skip,
        "skip-worktree entry in unchanged subtree must produce identical DIRC bytes to full walk"
    );
    let parsed_skip = dirc::parse_dirc(ObjectFormat::Sha1, &pruned_skip).unwrap();
    let skip_entry = parsed_skip
        .entries
        .iter()
        .find(|e| e.path.as_ref() == b"dir-dash/a.txt")
        .expect("dir-dash/a.txt entry present");
    assert_eq!(
        skip_entry.stat,
        dirc::StatFields::default(),
        "skip-worktree entry stat metadata must be zeroed rather than blindly reused"
    );

    // 9. Racy timestamps in an unchanged subtree must smudge `file_size` to 0
    // identically between pruned and full rebuilds.
    git_ok(
        &scratch,
        &["read-tree", "--reset", &hex::encode(h_pre_replace.bytes())],
    );
    git_ok(&scratch, &["update-index", "-q", "--refresh"]);
    let index_path = scratch.git_dir().join("index");
    let raw_before = fs::read(&index_path).unwrap();
    let parsed_before = dirc::parse_dirc(ObjectFormat::Sha1, &raw_before).unwrap();
    let racy_sec = parsed_before
        .entries
        .iter()
        .find(|e| e.path.as_ref() == b"dir-dash/a.txt")
        .expect("dir-dash/a.txt present")
        .stat
        .mtime_sec;
    fs::OpenOptions::new()
        .write(true)
        .open(&index_path)
        .unwrap()
        .set_modified(UNIX_EPOCH + Duration::from_secs(u64::from(racy_sec)))
        .unwrap();
    let expected_racy = snapshot_index(&scratch.git_dir()).unwrap();
    let mut pruned_cat = None;
    let pruned_racy = dirc::build_replacement_index(
        &git,
        ObjectFormat::Sha1,
        &target,
        &expected_racy,
        Some(&t_pre_replace),
        Some(&t_replace),
        &mut pruned_cat,
    )
    .expect("pruned rebuild with racy mtime");
    let mut full_cat = None;
    let full_racy = dirc::build_replacement_index(
        &git,
        ObjectFormat::Sha1,
        &target,
        &expected_racy,
        None,
        Some(&t_replace),
        &mut full_cat,
    )
    .expect("full rebuild with racy mtime");
    assert_eq!(
        pruned_racy, full_racy,
        "racy timestamp smudging in unchanged subtree must match full walk byte-for-byte"
    );
    let parsed_racy = dirc::parse_dirc(ObjectFormat::Sha1, &pruned_racy).unwrap();
    let racy_entry = parsed_racy
        .entries
        .iter()
        .find(|e| e.path.as_ref() == b"dir-dash/a.txt")
        .expect("dir-dash/a.txt entry present");
    assert_eq!(
        racy_entry.stat.file_size, 0,
        "racy entry in unchanged subtree must have file_size smudged to 0"
    );
}

#[cfg(debug_assertions)]
#[test]
fn single_file_rebuild_prunes_unchanged_sibling_subtrees_and_uses_single_open_loose_reads() {
    let Some(scratch) = init_scratch("dirc-prune-count") else {
        return;
    };
    let Some(git) = find_git(&scratch) else {
        return;
    };

    // Create 20 sibling directories plus one nested target directory.
    for i in 0..20 {
        let dir = scratch.work.join(format!("sib_{i:02}"));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("file.txt"), format!("sibling {i}\n")).unwrap();
    }
    fs::create_dir_all(scratch.work.join("changed/sub")).unwrap();
    fs::write(scratch.work.join("changed/sub/target.txt"), b"v1\n").unwrap();
    git_ok(&scratch, &["add", "-A"]);
    git_ok(&scratch, &["commit", "--quiet", "-m", "initial"]);
    let prior_head = head_id(&scratch);
    let prior_tree = head_tree(&scratch);

    // Edit one file inside changed/sub/target.txt (Git writes deflate-compressed loose trees).
    commit_path_bytes(&scratch, "changed/sub/target.txt", b"v2\n");
    let target_head = head_id(&scratch);
    let target_tree = head_tree(&scratch);

    git_ok(
        &scratch,
        &["read-tree", "--reset", &hex::encode(prior_head.bytes())],
    );
    git_ok(&scratch, &["update-index", "-q", "--refresh"]);
    let expected = snapshot_index(&scratch.git_dir()).unwrap();
    let target = ResetTarget::Commit(target_head.clone());

    // 1. Loose deflate-compressed trees: only 6 tree reads (root, changed, changed/sub x2),
    // zero git cat-file --batch spawns, and byte-identical output to full walk.
    let _ = dirc::take_dirc_object_read_count();
    let _ = pqvcs_cli_git::git::objects::take_cat_file_starts();
    let mut pruned_cat = None;
    let pruned_loose = dirc::build_replacement_index(
        &git,
        ObjectFormat::Sha1,
        &target,
        &expected,
        Some(&prior_tree),
        Some(&target_tree),
        &mut pruned_cat,
    )
    .expect("pruned loose rebuild");
    let pruned_reads = dirc::take_dirc_object_read_count();
    let cat_starts = pqvcs_cli_git::git::objects::take_cat_file_starts();

    let mut full_cat = None;
    let full_loose = dirc::build_replacement_index(
        &git,
        ObjectFormat::Sha1,
        &target,
        &expected,
        None,
        Some(&target_tree),
        &mut full_cat,
    )
    .expect("full loose rebuild");
    let full_reads = dirc::take_dirc_object_read_count();

    assert_eq!(pruned_loose, full_loose);
    assert_eq!(
        pruned_reads, 6,
        "expected only 6 tree reads (root, changed, changed/sub for prior+target), got {pruned_reads}"
    );
    assert_eq!(
        full_reads, 23,
        "full walk sanity check: 1 root + 20 siblings + changed + changed/sub"
    );
    assert_eq!(
        cat_starts, 0,
        "deflate-compressed loose trees must inflate in-process without spawning git cat-file"
    );

    // 2. Packed repository (`git gc`): still only 6 tree reads instead of 23.
    git_ok(&scratch, &["gc", "--quiet"]);
    let _ = dirc::take_dirc_object_read_count();
    let mut packed_cat = None;
    let pruned_packed = dirc::build_replacement_index(
        &git,
        ObjectFormat::Sha1,
        &target,
        &expected,
        Some(&prior_tree),
        Some(&target_tree),
        &mut packed_cat,
    )
    .expect("pruned packed rebuild");
    let packed_reads = dirc::take_dirc_object_read_count();
    assert_eq!(pruned_packed, full_loose);
    assert_eq!(
        packed_reads, 6,
        "packed repo must still read only 6 changed ancestor trees, got {packed_reads}"
    );
}
