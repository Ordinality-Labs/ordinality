use std::fs;

use super::*;

#[test]
fn export_reuses_sibling_subtrees_when_subdir_has_opaque_filter() {
    let mut scratch = Scratch::new();
    let root = scratch.fixture.repo.root().to_owned();
    fs::create_dir(root.join("tools")).unwrap();
    fs::write(root.join("tools/upper.sh"), b"tr a-z A-Z\n").unwrap();
    scratch.git(&["config", "filter.upper.clean", "sh tools/upper.sh"]);
    scratch.git(&["config", "filter.upper.required", "true"]);

    let dir_count = 24_usize;
    let (rev1, sibling_entries, sub_tree) = {
        let repo = &scratch.fixture.repo;
        let mut root_entries = Vec::with_capacity(dir_count + 2);
        let mut siblings = Vec::with_capacity(dir_count);
        for i in 0..dir_count {
            let name = format!("d{i:02}").into_bytes();
            let child = tree(
                repo,
                vec![entry(
                    b"f.txt",
                    EntryKind::File,
                    blob(repo, format!("sibling {i}\n").as_bytes()),
                )],
            );
            let dir_entry = entry(&name, EntryKind::Directory, child);
            siblings.push(dir_entry.clone());
            root_entries.push(dir_entry);
        }
        let sub = tree(
            repo,
            vec![
                entry(
                    b".gitattributes",
                    EntryKind::File,
                    blob(repo, b"*.up filter=upper\n"),
                ),
                entry(b"a.up", EntryKind::File, blob(repo, b"hello\n")),
            ],
        );
        root_entries.push(entry(b"sub", EntryKind::Directory, sub.clone()));
        root_entries.push(entry(b"root.txt", EntryKind::File, blob(repo, b"v1\n")));
        let root_tree = tree(repo, root_entries);
        let rev = scratch.revision(1, &root_tree, &[]);
        (rev, siblings, sub)
    };
    let view1 = scratch.save(&rev1, &[(b"main", &rev1)]);
    let report1 = scratch.plan();
    scratch.remember_export(&view1, &report1);

    // Mutate the external filter script and edit only root.txt.
    // All 24 sibling directories must reuse their parent Git subtrees,
    // while `sub/a.up` must still be re-cleaned by the mutated script.
    fs::write(root.join("tools/upper.sh"), b"printf 'MUTATED\\n'\n").unwrap();
    let rev2 = {
        let repo = &scratch.fixture.repo;
        let mut root_entries = sibling_entries;
        root_entries.push(entry(b"sub", EntryKind::Directory, sub_tree));
        root_entries.push(entry(b"root.txt", EntryKind::File, blob(repo, b"v2\n")));
        let root_tree = tree(repo, root_entries);
        scratch.revision(2, &root_tree, &[rev1])
    };
    scratch.save(&rev2, &[(b"main", &rev2)]);

    let _ = take_export_git_tree_reads();
    let report = scratch.plan();
    let git_tree_reads = take_export_git_tree_reads();
    assert!(
        git_tree_reads < dir_count,
        "expected sibling subtree reuse (< {dir_count} git tree reads), got {git_tree_reads}"
    );

    let record = scratch.record_of(&report.commits[0]);
    let git_root = parse_commit_body(FORMAT, &record.body).unwrap().tree;
    let root_entries = scratch.tree_of(&git_root);
    let sub_entries = scratch.tree_of(&get(&root_entries, b"sub").id);
    assert_eq!(
        scratch.raw("blob", &get(&sub_entries, b"a.up").id),
        b"MUTATED\n"
    );
}

#[cfg(unix)]
#[test]
fn export_reuses_unchanged_git_lfs_subtrees_and_blobs_without_scratch_writes() {
    use std::os::unix::fs::PermissionsExt;

    let mut scratch = Scratch::new();
    let root = scratch.fixture.repo.root().to_owned();
    let bin_dir = scratch.fixture.repo.dir().join("fake-lfs-bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let stub = bin_dir.join("git-lfs");
    fs::write(
        &stub,
        b"#!/bin/sh\nif [ \"$1\" = \"clean\" ]; then\n  printf 'version https://git-lfs.github.com/spec/v1\\n'\n  cksum\n  exit 0\nfi\nexit 1\n",
    )
    .unwrap();
    fs::set_permissions(&stub, fs::Permissions::from_mode(0o755)).unwrap();

    let existing_path = std::env::var_os("PATH").unwrap_or_default();
    let mut new_path = std::ffi::OsString::from(bin_dir.as_os_str());
    if !existing_path.is_empty() {
        new_path.push(":");
        new_path.push(&existing_path);
    }
    scratch._env.set("PATH", &new_path);

    scratch.git(&["config", "filter.lfs.clean", "git-lfs clean -- %f"]);
    scratch.git(&["config", "filter.lfs.required", "true"]);

    let asset_count = 10_usize;
    let (rev1, attr_blob, unchanged_dir, keep_entries) = {
        let repo = &scratch.fixture.repo;
        let attr_blob = blob(repo, b"*.bin filter=lfs diff=lfs merge=lfs -text\n");
        let mut unchanged_entries = Vec::with_capacity(asset_count);
        let mut keep_entries = Vec::with_capacity(asset_count);
        for i in 0..asset_count {
            unchanged_entries.push(entry(
                format!("asset_{i:02}.bin").as_bytes(),
                EntryKind::File,
                blob(repo, format!("unchanged payload {i}\n").as_bytes()),
            ));
            keep_entries.push(entry(
                format!("keep_{i:02}.bin").as_bytes(),
                EntryKind::File,
                blob(repo, format!("keep payload {i}\n").as_bytes()),
            ));
        }
        let unchanged_dir = tree(repo, unchanged_entries);
        let mut mixed_entries = keep_entries.clone();
        mixed_entries.push(entry(
            b"edit.bin",
            EntryKind::File,
            blob(repo, b"editable v1\n"),
        ));
        let mixed_dir = tree(repo, mixed_entries);
        let root_tree = tree(
            repo,
            vec![
                entry(b".gitattributes", EntryKind::File, attr_blob.clone()),
                entry(b"mixed", EntryKind::Directory, mixed_dir),
                entry(b"root.txt", EntryKind::File, blob(repo, b"v1\n")),
                entry(b"unchanged", EntryKind::Directory, unchanged_dir.clone()),
            ],
        );
        let rev = scratch.revision(1, &root_tree, &[]);
        (rev, attr_blob, unchanged_dir, keep_entries)
    };
    let view1 = scratch.save(&rev1, &[(b"main", &rev1)]);
    let report1 = scratch.plan();
    scratch.remember_export(&view1, &report1);

    // Commit 2: edit only root.txt. Both `unchanged/` and `mixed/` must reuse
    // their parent Git subtrees with 0 hash-object calls and 0 scratch writes.
    let rev2 = {
        let repo = &scratch.fixture.repo;
        let mut mixed_entries = keep_entries.clone();
        mixed_entries.push(entry(
            b"edit.bin",
            EntryKind::File,
            blob(repo, b"editable v1\n"),
        ));
        let mixed_dir = tree(repo, mixed_entries);
        let root_tree = tree(
            repo,
            vec![
                entry(b".gitattributes", EntryKind::File, attr_blob.clone()),
                entry(b"mixed", EntryKind::Directory, mixed_dir),
                entry(b"root.txt", EntryKind::File, blob(repo, b"v2\n")),
                entry(b"unchanged", EntryKind::Directory, unchanged_dir.clone()),
            ],
        );
        scratch.revision(2, &root_tree, &[rev1])
    };
    let view2 = scratch.save(&rev2, &[(b"main", &rev2)]);

    let _ = take_export_git_tree_reads();
    let _ = pqvcs_cli_git::git::convert::take_clean_with_git_calls();
    let _ = pqvcs_cli_git::git::convert::take_clean_scratch_writes();
    let report2 = scratch.plan();
    scratch.remember_export(&view2, &report2);
    assert_eq!(
        pqvcs_cli_git::git::convert::take_clean_with_git_calls(),
        0,
        "unchanged LFS commit must not invoke git hash-object"
    );
    assert_eq!(
        pqvcs_cli_git::git::convert::take_clean_scratch_writes(),
        0,
        "unchanged LFS commit must not write to scratch disk"
    );
    assert!(
        take_export_git_tree_reads() <= 1,
        "unchanged LFS directories must reuse parent Git subtrees"
    );

    // Commit 3: edit only mixed/edit.bin while all 10 mixed/keep_*.bin files
    // and unchanged/ remain untouched. Only mixed/edit.bin may invoke hash-object,
    // and no unchanged LFS file may be written to scratch disk.
    let rev3 = {
        let repo = &scratch.fixture.repo;
        let mut mixed_entries = keep_entries.clone();
        mixed_entries.push(entry(
            b"edit.bin",
            EntryKind::File,
            blob(repo, b"editable v2\n"),
        ));
        let mixed_dir = tree(repo, mixed_entries);
        let root_tree = tree(
            repo,
            vec![
                entry(b".gitattributes", EntryKind::File, attr_blob.clone()),
                entry(b"mixed", EntryKind::Directory, mixed_dir),
                entry(b"root.txt", EntryKind::File, blob(repo, b"v2\n")),
                entry(b"unchanged", EntryKind::Directory, unchanged_dir.clone()),
            ],
        );
        scratch.revision(3, &root_tree, &[rev2])
    };
    let view3 = scratch.save(&rev3, &[(b"main", &rev3)]);

    let _ = pqvcs_cli_git::git::convert::take_clean_with_git_calls();
    let _ = pqvcs_cli_git::git::convert::take_clean_scratch_writes();
    let report3 = scratch.plan();
    scratch.remember_export(&view3, &report3);
    assert_eq!(
        pqvcs_cli_git::git::convert::take_clean_with_git_calls(),
        1,
        "only the single modified LFS file should invoke git hash-object"
    );
    assert_eq!(
        pqvcs_cli_git::git::convert::take_clean_scratch_writes(),
        0,
        "unchanged LFS files must not be staged to scratch disk"
    );

    // Commit 4: change filter.lfs.clean to a custom command; reuse must be
    // disabled so the new filter config takes effect.
    fs::create_dir_all(root.join("tools")).unwrap();
    fs::write(
        root.join("tools/custom_lfs.sh"),
        b"printf 'CUSTOM-LFS\\n'\n",
    )
    .unwrap();
    scratch.git(&["config", "filter.lfs.clean", "sh tools/custom_lfs.sh"]);
    let rev4 = {
        let repo = &scratch.fixture.repo;
        let mut mixed_entries = keep_entries;
        mixed_entries.push(entry(
            b"edit.bin",
            EntryKind::File,
            blob(repo, b"editable v2\n"),
        ));
        let mixed_dir = tree(repo, mixed_entries);
        let root_tree = tree(
            repo,
            vec![
                entry(b".gitattributes", EntryKind::File, attr_blob),
                entry(b"mixed", EntryKind::Directory, mixed_dir),
                entry(b"root.txt", EntryKind::File, blob(repo, b"v3\n")),
                entry(b"unchanged", EntryKind::Directory, unchanged_dir),
            ],
        );
        scratch.revision(4, &root_tree, &[rev3])
    };
    scratch.save(&rev4, &[(b"main", &rev4)]);

    let _ = pqvcs_cli_git::git::convert::take_clean_with_git_calls();
    let report4 = scratch.plan();
    assert!(
        pqvcs_cli_git::git::convert::take_clean_with_git_calls() >= 1,
        "changing filter.lfs.clean to a custom script must re-clean LFS files"
    );
    let record4 = scratch.record_of(&report4.commits[0]);
    let git_root4 = parse_commit_body(FORMAT, &record4.body).unwrap().tree;
    let root_entries4 = scratch.tree_of(&git_root4);
    let mixed_entries4 = scratch.tree_of(&get(&root_entries4, b"mixed").id);
    assert_eq!(
        scratch.raw("blob", &get(&mixed_entries4, b"keep_00.bin").id),
        b"CUSTOM-LFS\n"
    );
}

#[cfg(unix)]
#[test]
fn export_reuses_unchanged_custom_filter_and_respects_config_change_and_opt_out() {
    let mut scratch = Scratch::new();
    scratch.git(&["config", "filter.upper.clean", "tr a-z A-Z"]);
    scratch.git(&["config", "filter.upper.required", "true"]);

    let (rev1, attr_blob, unchanged_dir, keep_entries) = {
        let repo = &scratch.fixture.repo;
        let attr_blob = blob(repo, b"*.up filter=upper\n");
        let unchanged_dir = tree(
            repo,
            (0..8_usize)
                .map(|i| {
                    entry(
                        format!("u_{i:02}.up").as_bytes(),
                        EntryKind::File,
                        blob(repo, format!("unchanged {i}\n").as_bytes()),
                    )
                })
                .collect(),
        );
        let keep_entries: Vec<TreeEntry> = (0..8_usize)
            .map(|i| {
                entry(
                    format!("k_{i:02}.up").as_bytes(),
                    EntryKind::File,
                    blob(repo, format!("keep {i}\n").as_bytes()),
                )
            })
            .collect();
        let mut mixed_entries = keep_entries.clone();
        mixed_entries.push(entry(b"edit.up", EntryKind::File, blob(repo, b"v1\n")));
        let mixed_dir = tree(repo, mixed_entries);
        let root_tree = tree(
            repo,
            vec![
                entry(b".gitattributes", EntryKind::File, attr_blob.clone()),
                entry(b"mixed", EntryKind::Directory, mixed_dir),
                entry(b"unchanged", EntryKind::Directory, unchanged_dir.clone()),
            ],
        );
        (
            scratch.revision(1, &root_tree, &[]),
            attr_blob,
            unchanged_dir,
            keep_entries,
        )
    };
    let view1 = scratch.save(&rev1, &[(b"main", &rev1)]);
    let report1 = scratch.plan();
    scratch.remember_export(&view1, &report1);

    // Commit 2: edit only mixed/edit.up; unchanged/ and mixed/k_*.up must be reused.
    let rev2 = {
        let repo = &scratch.fixture.repo;
        let mut mixed_entries = keep_entries.clone();
        mixed_entries.push(entry(b"edit.up", EntryKind::File, blob(repo, b"v2\n")));
        let mixed_dir = tree(repo, mixed_entries);
        let root_tree = tree(
            repo,
            vec![
                entry(b".gitattributes", EntryKind::File, attr_blob.clone()),
                entry(b"mixed", EntryKind::Directory, mixed_dir),
                entry(b"unchanged", EntryKind::Directory, unchanged_dir.clone()),
            ],
        );
        scratch.revision(2, &root_tree, &[rev1])
    };
    let view2 = scratch.save(&rev2, &[(b"main", &rev2)]);
    let _ = super::convert::take_clean_with_git_calls();
    let _ = take_export_git_tree_reads();
    let report2 = scratch.plan();
    scratch.remember_export(&view2, &report2);
    assert_eq!(
        super::convert::take_clean_with_git_calls(),
        1,
        "only the single edited custom-filtered file should be cleaned"
    );
    assert!(
        take_export_git_tree_reads() <= 2,
        "unchanged custom-filtered subtree should be reused without reading its Git tree"
    );
    let record2 = scratch.record_of(&report2.commits[0]);
    let git_root2 = parse_commit_body(FORMAT, &record2.body).unwrap().tree;
    let mixed2 = scratch.tree_of(&get(&scratch.tree_of(&git_root2), b"mixed").id);
    assert_eq!(scratch.raw("blob", &get(&mixed2, b"edit.up").id), b"V2\n");
    assert_eq!(
        scratch.raw("blob", &get(&mixed2, b"k_00.up").id),
        b"KEEP 0\n"
    );

    // Commit 3: opt out via `filter.upper.deterministic = false`; all files must be re-cleaned.
    scratch.git(&["config", "filter.upper.deterministic", "false"]);
    let rev3 = {
        let repo = &scratch.fixture.repo;
        let mut mixed_entries = keep_entries.clone();
        mixed_entries.push(entry(b"edit.up", EntryKind::File, blob(repo, b"v2\n")));
        let mixed_dir = tree(repo, mixed_entries);
        let root_tree = tree(
            repo,
            vec![
                entry(b".gitattributes", EntryKind::File, attr_blob.clone()),
                entry(b"mixed", EntryKind::Directory, mixed_dir),
                entry(b"note.txt", EntryKind::File, blob(repo, b"touch\n")),
                entry(b"unchanged", EntryKind::Directory, unchanged_dir.clone()),
            ],
        );
        scratch.revision(3, &root_tree, &[rev2])
    };
    let view3 = scratch.save(&rev3, &[(b"main", &rev3)]);
    let _ = super::convert::take_clean_with_git_calls();
    let report3 = scratch.plan();
    scratch.remember_export(&view3, &report3);
    assert!(
        super::convert::take_clean_with_git_calls() >= 1,
        "filter.upper.deterministic = false must force re-cleaning"
    );

    // Re-enable determinism and change the filter command; reuse must be invalidated.
    scratch.git(&["config", "--unset", "filter.upper.deterministic"]);
    scratch.git(&["config", "filter.upper.clean", "tr a-z n-za-m"]);
    let rev4 = {
        let repo = &scratch.fixture.repo;
        let mut mixed_entries = keep_entries;
        mixed_entries.push(entry(b"edit.up", EntryKind::File, blob(repo, b"v2\n")));
        let mixed_dir = tree(repo, mixed_entries);
        let root_tree = tree(
            repo,
            vec![
                entry(b".gitattributes", EntryKind::File, attr_blob),
                entry(b"mixed", EntryKind::Directory, mixed_dir),
                entry(b"note.txt", EntryKind::File, blob(repo, b"touch2\n")),
                entry(b"unchanged", EntryKind::Directory, unchanged_dir),
            ],
        );
        scratch.revision(4, &root_tree, &[rev3])
    };
    let view4 = scratch.save(&rev4, &[(b"main", &rev4)]);
    let report4 = scratch.plan();
    scratch.remember_export(&view4, &report4);
    let record4 = scratch.record_of(&report4.commits[0]);
    let git_root4 = parse_commit_body(FORMAT, &record4.body).unwrap().tree;
    let unchanged4 = scratch.tree_of(&get(&scratch.tree_of(&git_root4), b"unchanged").id);
    assert_eq!(
        scratch.raw("blob", &get(&unchanged4, b"u_00.up").id),
        b"hapunatrq 0\n"
    );
}

#[test]
fn export_reads_packed_parent_trees_with_zero_loose_opens() {
    let mut scratch = Scratch::new();
    let (rev1, sub_tree) = {
        let repo = &scratch.fixture.repo;
        let sub = tree(
            repo,
            vec![entry(b"a.txt", EntryKind::File, blob(repo, b"alpha\n"))],
        );
        let root_tree = tree(
            repo,
            vec![
                entry(b"sub", EntryKind::Directory, sub.clone()),
                entry(b"root.txt", EntryKind::File, blob(repo, b"v1\n")),
            ],
        );
        (scratch.revision(1, &root_tree, &[]), sub)
    };
    let view1 = scratch.save(&rev1, &[(b"main", &rev1)]);
    let report1 = scratch.plan();
    scratch.remember_export(&view1, &report1);

    // Publish refs and pack all historical Git objects so none remain loose.
    let head_hex = hex::encode(report1.commits[0].git.bytes());
    scratch.git(&["update-ref", "refs/heads/main", &head_hex]);
    scratch.git(&["gc", "--quiet", "--prune=now"]);

    let rev2 = {
        let repo = &scratch.fixture.repo;
        let root_tree = tree(
            repo,
            vec![
                entry(b"sub", EntryKind::Directory, sub_tree),
                entry(b"root.txt", EntryKind::File, blob(repo, b"v2\n")),
            ],
        );
        scratch.revision(2, &root_tree, &[rev1])
    };
    scratch.save(&rev2, &[(b"main", &rev2)]);

    let _ = pqvcs_cli_git::git::objects::zlib::take_loose_object_opens();
    let _ = pqvcs_cli_git::git::objects::take_cat_file_starts();
    let report2 = scratch.plan();
    assert_eq!(
        pqvcs_cli_git::git::objects::zlib::take_loose_object_opens(),
        0,
        "export reading packed parent trees must not probe missing loose object files"
    );
    assert_eq!(
        pqvcs_cli_git::git::objects::take_cat_file_starts(),
        0,
        "export reading packed parent trees must stay in-process"
    );
    let record2 = scratch.record_of(&report2.commits[0]);
    let git_root2 = parse_commit_body(FORMAT, &record2.body).unwrap().tree;
    let root_entries2 = scratch.tree_of(&git_root2);
    assert_eq!(
        scratch.raw("blob", &get(&root_entries2, b"root.txt").id),
        b"v2\n"
    );
}
