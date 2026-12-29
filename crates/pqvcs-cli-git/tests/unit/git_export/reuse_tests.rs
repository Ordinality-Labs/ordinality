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

#[test]
fn pack_object_type_caches_delta_chains_and_avoids_repeat_seeks() {
    use pqvcs_cli_git::git::objects::pack::{take_pack_read_stats, PackStore};

    for use_ref_delta in [false, true] {
        let scratch = Scratch::new();
        let root = scratch.fixture.repo.root().to_owned();
        if use_ref_delta {
            scratch.git(&["config", "pack.useRefDelta", "true"]);
        } else {
            scratch.git(&["config", "pack.useRefDelta", "false"]);
        }

        let mut base: Vec<u8> = (0..4096usize)
            .map(|i| b'a' + ((i.wrapping_mul(13).wrapping_add(7)) % 26) as u8)
            .collect();
        let mut blob_ids = Vec::new();
        for step in 0..16usize {
            let pos = (step * 97) % base.len();
            base[pos] = b'A' + (step % 26) as u8;
            let name = format!("delta_{step:02}.txt");
            fs::write(root.join(&name), &base).unwrap();
            scratch.git(&["add", &name]);
            let oid_hex = scratch.git(&["rev-parse", &format!(":{name}")]);
            let raw = hex::decode(std::str::from_utf8(&oid_hex).unwrap().trim()).unwrap();
            blob_ids.push(GitId::new(FORMAT, &raw).unwrap());
        }
        scratch.git(&["commit", "-m", "delta chain"]);
        scratch.git(&["repack", "-a", "-d", "-q", "--depth=20", "--window=20"]);

        let objects_dir = scratch.git.common_dir().join("objects");
        let mut store = PackStore::open(&objects_dir, FORMAT).unwrap();

        let _ = take_pack_read_stats();
        for id in &blob_ids {
            assert_eq!(store.object_type(id), Some(GitObjectType::Blob));
        }
        let first_pass = take_pack_read_stats();
        assert!(
            first_pass.pack_seeks > 0,
            "first object_type pass must read pack headers (ref_delta={use_ref_delta})"
        );
        assert!(
            first_pass.pack_seeks <= blob_ids.len(),
            "shared delta bases must not be re-sought: got {} seeks for {} blobs (ref_delta={use_ref_delta})",
            first_pass.pack_seeks,
            blob_ids.len()
        );
        assert_eq!(
            first_pass.entry_inflations, 0,
            "object_type must resolve types without inflating payloads"
        );

        let _ = take_pack_read_stats();
        for id in &blob_ids {
            assert_eq!(store.object_type(id), Some(GitObjectType::Blob));
        }
        let second_pass = take_pack_read_stats();
        assert_eq!(
            second_pass.pack_seeks, 0,
            "repeat object_type lookups in the same PackStore must repeat zero seeks (ref_delta={use_ref_delta})"
        );
        assert_eq!(
            second_pass.pack_reads, 0,
            "repeat object_type lookups in the same PackStore must repeat zero reads (ref_delta={use_ref_delta})"
        );
    }
}

#[test]
fn packed_sibling_export_checks_packs_first_and_caches_verified_types() {
    use pqvcs_cli_git::git::objects::pack::take_pack_read_stats;
    use pqvcs_cli_git::git::objects::{take_cat_file_check_starts, take_cat_file_starts};

    // Part 1: Multi-commit export in a single Objects session probes each
    // unchanged packed sibling at most once and populates verified_types.
    let mut scratch = Scratch::new();
    let sibling_count = 20_usize;
    let (rev1, sibling_entries) = {
        let repo = &scratch.fixture.repo;
        let mut siblings = Vec::with_capacity(sibling_count);
        for i in 0..sibling_count {
            siblings.push(entry(
                format!("sib_{i:02}.txt").as_bytes(),
                EntryKind::File,
                blob(repo, format!("unchanged sibling payload {i}\n").as_bytes()),
            ));
        }
        let mut root_entries = siblings.clone();
        root_entries.push(entry(b"edit.txt", EntryKind::File, blob(repo, b"v1\n")));
        let root_tree = tree(repo, root_entries);
        (scratch.revision(1, &root_tree, &[]), siblings)
    };
    let view1 = scratch.save(&rev1, &[(b"main", &rev1)]);
    let report1 = scratch.plan();
    scratch.remember_export(&view1, &report1);
    let head1_hex = git_hex(&report1.commits[0].git);
    scratch.git(&["update-ref", "refs/heads/main", &head1_hex]);
    scratch.git(&["gc", "--prune=now", "--quiet"]);

    let rev2 = {
        let repo = &scratch.fixture.repo;
        let mut root_entries = sibling_entries.clone();
        root_entries.push(entry(b"edit.txt", EntryKind::File, blob(repo, b"v2\n")));
        let root_tree = tree(repo, root_entries);
        scratch.revision(2, &root_tree, std::slice::from_ref(&rev1))
    };
    let rev3 = {
        let repo = &scratch.fixture.repo;
        let mut root_entries = sibling_entries;
        root_entries.push(entry(b"edit.txt", EntryKind::File, blob(repo, b"v3\n")));
        let root_tree = tree(repo, root_entries);
        scratch.revision(3, &root_tree, std::slice::from_ref(&rev2))
    };
    scratch.save(&rev3, &[(b"main", &rev3)]);

    let cfg = config::read(&scratch.git, &scratch.fixture.repo).unwrap();
    let mapping = mapping::load(&scratch.fixture.repo, &scratch.fixture.idx).unwrap();
    let wc = load::<View>(
        &scratch.fixture.repo,
        scratch.fixture.idx.current_view().unwrap(),
    )
    .unwrap()
    .working_copy;
    let batch = scratch.fixture.repo.store().batch();
    let mut exporter = Exporter {
        objects: Objects {
            repo: &scratch.fixture.repo,
            store: &batch,
            tree_cache: pqvcs_cli_core::wc::tree::TreeCache::new(&batch),
            git: &scratch.git,
            cfg: &cfg,
            writer: scratch.writer(),
            reader: None,
            checker: None,
            verified_types: HashMap::new(),
        },
        attrs_loader: AttributesLoader::new(&scratch.fixture.repo, &cfg),
        budget_cache: HashMap::new(),
        scratch: AttributeScratch::new(&scratch.fixture.repo, &cfg),
        filter_state: FilterState::load(&scratch.fixture.repo),
        driver_fingerprints: convert::compute_driver_fingerprints(
            scratch.fixture.repo.root(),
            &cfg,
        ),
        idx: &scratch.fixture.idx,
        signer: &scratch.fixture.device,
        mapping: &mapping,
        resolved: HashMap::new(),
        written: HashMap::new(),
        commits: Vec::new(),
        warnings: Vec::new(),
        verified_stats_by_commit: HashMap::new(),
    };

    let _ = take_pack_read_stats();
    let _ = take_cat_file_starts();
    let _ = take_cat_file_check_starts();
    let _ = pqvcs_cli_git::git::objects::zlib::take_loose_object_opens();
    let working_copies = std::collections::HashSet::from([&wc]);
    exporter.resolve(&rev3, &working_copies).unwrap();
    let stats = take_pack_read_stats();
    assert_eq!(exporter.commits.len(), 2);
    assert_eq!(take_cat_file_starts(), 0);
    assert_eq!(take_cat_file_check_starts(), 0);
    assert_eq!(
        pqvcs_cli_git::git::objects::zlib::take_loose_object_opens(),
        0
    );
    assert!(
        stats.pack_seeks > 0 && stats.pack_seeks <= sibling_count + 4,
        "multi-commit export must probe each unchanged packed sibling at most once, got {} seeks for {} siblings",
        stats.pack_seeks,
        sibling_count
    );
    assert!(
        exporter.objects.verified_types.len() >= sibling_count,
        "Objects::verified_types must cache verified sibling object types, got {} entries",
        exporter.objects.verified_types.len()
    );
    drop(exporter);
    drop(batch);

    // Part 2: Packfiles are checked before loose object paths. Even if a loose
    // file exists at the object's path, a packed non-blob entry must be
    // rejected via its packed type rather than accepted by loose_object_exists.
    let mut corrupt = Scratch::new();
    let old_wc = init_view(&corrupt);
    let keep = blob(&corrupt.fixture.repo, b"keep\n");
    let edit_a = blob(&corrupt.fixture.repo, b"a\n");
    let edit_b = blob(&corrupt.fixture.repo, b"b\n");
    let parent_tree_ord = tree(
        &corrupt.fixture.repo,
        vec![
            entry(b"keep", EntryKind::File, keep.clone()),
            entry(b"edit", EntryKind::File, edit_a),
        ],
    );
    let parent_rev = corrupt.revision(10, &parent_tree_ord, &[]);
    let writer = corrupt.writer();
    let wrong_type_id = writer.write(GitObjectType::Tree, b"").unwrap();
    let edit_git_id = writer.write(GitObjectType::Blob, b"a\n").unwrap();
    let bad_root = writer
        .write(
            GitObjectType::Tree,
            &tree_body(&[
                GitTreeEntry {
                    mode: 0o100644,
                    name: b"keep".to_vec(),
                    id: wrong_type_id.clone(),
                },
                GitTreeEntry {
                    mode: 0o100644,
                    name: b"edit".to_vec(),
                    id: edit_git_id,
                },
            ])
            .unwrap(),
        )
        .unwrap();
    writer.flush().unwrap();
    let bad_commit = observe(&mut corrupt, &old_wc, &parent_rev, bad_root, vec![], vec![]);
    corrupt.git(&["update-ref", "refs/heads/main", &git_hex(&bad_commit)]);
    corrupt.git(&["gc", "--prune=now", "--quiet"]);

    // Plant a loose file at wrong_type_id's path alongside the packed tree object.
    let wrong_hex = git_hex(&wrong_type_id);
    let loose_dir = corrupt
        .git
        .common_dir()
        .join("objects")
        .join(&wrong_hex[..2]);
    fs::create_dir_all(&loose_dir).unwrap();
    fs::write(loose_dir.join(&wrong_hex[2..]), b"placeholder").unwrap();
    assert!(loose_object_exists(&corrupt.git, &wrong_type_id));

    let child_tree_ord = tree(
        &corrupt.fixture.repo,
        vec![
            entry(b"keep", EntryKind::File, keep),
            entry(b"edit", EntryKind::File, edit_b),
        ],
    );
    let child_rev = corrupt.revision(11, &child_tree_ord, std::slice::from_ref(&parent_rev));
    corrupt.save(&child_rev, &[(b"main", &child_rev)]);
    let f = &mut corrupt.fixture;
    let mapping = mapping::load(&f.repo, &f.idx).unwrap();
    let err = export(&f.repo, &mut f.idx, &f.device, &mapping, &corrupt.git).unwrap_err();
    assert!(
        matches!(
            err,
            CliError::GitData("unexpected Git object type during export")
        ),
        "expected pack-first type check to reject non-blob even when loose path exists, got {err:?}"
    );
}

#[test]
fn replacement_refs_skip_in_process_pack_and_loose_exists_shortcuts() {
    use pqvcs_cli_git::git::objects::take_cat_file_check_starts;

    let mut scratch = Scratch::new();
    let repo = &scratch.fixture.repo;
    let keep = blob(repo, b"keep\n");
    let edit_v1 = blob(repo, b"v1\n");
    let edit_v2 = blob(repo, b"v2\n");
    let tree_v1 = tree(
        repo,
        vec![
            entry(b"keep", EntryKind::File, keep.clone()),
            entry(b"edit", EntryKind::File, edit_v1),
        ],
    );
    let rev1 = scratch.revision(1, &tree_v1, &[]);
    let view1 = scratch.save(&rev1, &[(b"main", &rev1)]);
    let report1 = scratch.plan();
    scratch.remember_export(&view1, &report1);
    let rec1 = scratch.record_of(&report1.commits[0]);
    let parsed1 = parse_commit_body(FORMAT, &rec1.body).unwrap();
    let keep_git_id = get(&scratch.tree_of(&parsed1.tree), b"keep").id.clone();

    // Pack the repository, then replace `keep_git_id` (a blob) with a tree via
    // `refs/replace/<oid>`. Objects::exists must skip in-process pack and loose
    // shortcuts and delegate to CatFileCheck, which observes the replacement.
    scratch.git(&["update-ref", "refs/heads/main", &git_hex(&rec1.id)]);
    scratch.git(&["gc", "--prune=now", "--quiet"]);
    scratch.git(&[
        "update-ref",
        &format!("refs/replace/{}", git_hex(&keep_git_id)),
        &git_hex(&parsed1.tree),
    ]);

    let tree_v2 = tree(
        &scratch.fixture.repo,
        vec![
            entry(b"keep", EntryKind::File, keep),
            entry(b"edit", EntryKind::File, edit_v2),
        ],
    );
    let rev2 = scratch.revision(2, &tree_v2, std::slice::from_ref(&rev1));
    scratch.save(&rev2, &[(b"main", &rev2)]);

    let _ = take_cat_file_check_starts();
    let f = &mut scratch.fixture;
    let mapping = mapping::load(&f.repo, &f.idx).unwrap();
    let err = export(&f.repo, &mut f.idx, &f.device, &mapping, &scratch.git).unwrap_err();
    assert!(
        matches!(
            err,
            CliError::GitData("unexpected Git object type during export")
        ),
        "expected CatFileCheck to observe replacement ref type mismatch, got {err:?}"
    );
    assert!(
        take_cat_file_check_starts() >= 1,
        "replacement refs must delegate existence checks to CatFileCheck"
    );
}

fn file_rev(s: &Scratch, tag: u8, bytes: &[u8], parent: Option<&ObjectId>) -> ObjectId {
    let repo = &s.fixture.repo;
    let t = tree(
        repo,
        vec![entry(b"f.txt", EntryKind::File, blob(repo, bytes))],
    );
    let parents = parent.cloned().into_iter().collect::<Vec<_>>();
    s.revision(tag, &t, &parents)
}

fn exported_git(report: &ExportReport, rev: &ObjectId) -> GitId {
    report
        .commits
        .iter()
        .find(|c| &c.revision == rev)
        .unwrap()
        .git
        .clone()
}

fn save_with_tags(
    s: &mut Scratch,
    tip: &ObjectId,
    branches: &[(&[u8], &ObjectId)],
    tags: &[(&[u8], &ObjectId)],
) -> View {
    let empty = store(&s.fixture.repo, &Tree::empty()).unwrap();
    let wc = s.revision(99, &empty, std::slice::from_ref(tip));
    let to_vec = |items: &[(&[u8], &ObjectId)]| {
        items
            .iter()
            .map(|(n, id)| (n.to_vec(), (*id).clone()))
            .collect()
    };
    let view =
        View::new_with_workspaces(wc.clone(), to_vec(branches), to_vec(tags), vec![]).unwrap();
    let f = &mut s.fixture;
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::SAVE,
        &view,
        &[tip.clone(), wc],
        None,
    )
    .unwrap();
    view
}

#[test]
fn export_skips_object_probes_for_unchanged_packed_loose_and_annotated_tags() {
    use pqvcs_cli_git::git::objects::pack::take_pack_read_stats;
    use pqvcs_cli_git::git::objects::{take_cat_file_check_starts, take_cat_file_starts};

    let mut s = Scratch::new();
    let tag_count = 16_usize;
    let tag_specs: Vec<(Vec<u8>, ObjectId)> = (0..tag_count)
        .map(|i| {
            let rev = file_rev(&s, (i + 1) as u8, format!("t{i}\n").as_bytes(), None);
            (format!("t{i:02}").into_bytes(), rev)
        })
        .collect();
    let main1 = file_rev(&s, 40, b"v1\n", None);
    let tag_refs: Vec<(&[u8], &ObjectId)> =
        tag_specs.iter().map(|(n, id)| (n.as_slice(), id)).collect();
    let view1 = save_with_tags(&mut s, &main1, &[(b"main", &main1)], &tag_refs);
    let report1 = s.plan();
    s.remember_export(&view1, &report1);
    s.git(&["gc", "--prune=now", "--quiet"]);

    // Packed mode: changing only `main` must not probe the 16 unchanged packed tags.
    let main2 = file_rev(&s, 41, b"v2\n", Some(&main1));
    let view2 = save_with_tags(&mut s, &main2, &[(b"main", &main2)], &tag_refs);
    let _ = (
        take_pack_read_stats(),
        take_cat_file_starts(),
        take_cat_file_check_starts(),
    );
    let report2 = s.plan();
    let pack_stats = take_pack_read_stats();
    assert_eq!((report2.commits.len(), report2.updates.len()), (1, 1));
    assert_eq!(report2.updates[0].name, MAIN_REF);
    assert_eq!(
        (take_cat_file_starts(), take_cat_file_check_starts()),
        (0, 0)
    );
    assert!(
        pack_stats.pack_seeks < tag_count,
        "unchanged packed tags must not be probed: got {} pack seeks for {tag_count} tags",
        pack_stats.pack_seeks
    );
    s.remember_export(&view2, &report2);

    // Loose mode + peeled annotated tag: unchanged loose and annotated tags must not be probed.
    let loose_rev = file_rev(&s, 42, b"loose\n", None);
    let annot_rev = file_rev(&s, 43, b"annot\n", None);
    let mut all_tags = tag_refs;
    all_tags.push((b"loose-tag", &loose_rev));
    all_tags.push((b"annot-tag", &annot_rev));
    let view3 = save_with_tags(&mut s, &main2, &[(b"main", &main2)], &all_tags);
    let report3 = s.plan();
    s.remember_export(&view3, &report3);
    let annot_git = exported_git(&report3, &annot_rev);
    s.git(&[
        "tag",
        "-f",
        "-a",
        "annot-tag",
        "-m",
        "annotated",
        &git_hex(&annot_git),
    ]);
    s.remove_object(&exported_git(&report3, &loose_rev));
    s.remove_object(&annot_git);

    let main3 = file_rev(&s, 44, b"v3\n", Some(&main2));
    save_with_tags(&mut s, &main3, &[(b"main", &main3)], &all_tags);
    let report4 = s.plan();
    assert_eq!((report4.commits.len(), report4.updates.len()), (1, 1));
    assert_eq!(report4.commits[0].revision, main3);
    assert_eq!(report4.updates[0].name, MAIN_REF);
    assert!(report4.warnings.is_empty());
}

#[test]
fn export_resolves_shared_refs_pruned_wc_parents_and_ignorecase_collisions() {
    let mut s = Scratch::new();
    let shared = file_rev(&s, 50, b"shared\n", None);
    let main = file_rev(&s, 51, b"main\n", None);
    let view1 = s.save(&main, &[(b"a-unchanged", &shared), (b"main", &main)]);
    let report1 = s.plan();
    s.remember_export(&view1, &report1);

    // Shared revision between an earlier unchanged branch and a new branch must still be resolved.
    s.remove_object(&exported_git(&report1, &shared));
    let view2 = s.save(
        &main,
        &[
            (b"a-unchanged", &shared),
            (b"main", &main),
            (b"z-new", &shared),
        ],
    );
    let report2 = s.plan();
    assert_eq!((report2.commits.len(), report2.updates.len()), (1, 1));
    assert_eq!(report2.commits[0].revision, shared);
    assert_eq!(report2.updates[0].name, b"refs/heads/z-new");
    s.remember_export(&view2, &report2);
    assert!(s.git(&["fsck", "--strict"]).is_empty());

    // Pruned working-copy parent commit must still be unconditionally resolved and restored.
    s.remove_object(&exported_git(&report1, &main));
    let report3 = s.plan();
    assert_eq!(report3.commits.len(), 1);
    assert_eq!(report3.commits[0].revision, main);
    assert!(report3.updates.is_empty() && report3.warnings.is_empty());

    // core.ignorecase=true must still filter a new case-colliding ref against an unchanged ref.
    s.git(&["config", "core.ignorecase", "true"]);
    s.save(
        &main,
        &[
            (b"Main", &main),
            (b"a-unchanged", &shared),
            (b"main", &main),
            (b"z-new", &shared),
        ],
    );
    let report4 = s.plan();
    assert!(report4.updates.is_empty());
    assert!(
        report4
            .warnings
            .iter()
            .any(|msg| msg.contains("refs/heads/Main")),
        "expected ignorecase collision warning for refs/heads/Main, got {:?}",
        report4.warnings
    );
}
