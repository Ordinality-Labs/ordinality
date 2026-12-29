use std::fs;

use pqvcs_kernel::git::ObjectFormat;

use super::{
    build_nested_tree, config, empty_marker, ensure_rescue, git_write_tree, load,
    read_nested_tree_file, recorded_rescue_base, store, Change, Git, GitId, GitSyncRecord,
    HeadState, Scratch, TestDirSpec,
};

#[test]
fn rescue_reuses_sibling_directories_when_subdir_sets_ident() {
    let mut scratch = Scratch::new();
    let root = scratch.fixture.repo.root().to_path_buf();

    let dir_count = 24_usize;
    let mut dir_names = Vec::with_capacity(dir_count);
    let mut file_bodies = Vec::with_capacity(dir_count);
    for i in 0..dir_count {
        dir_names.push(format!("d{i:02}"));
        file_bodies.push(format!("sibling {i}\n").into_bytes());
    }
    let mut specs = Vec::with_capacity(dir_count + 2);
    specs.push((
        "sub",
        vec![
            (".gitattributes", b"*.txt ident\n".as_slice()),
            ("id.txt", b"$Id$\n".as_slice()),
        ],
    ));
    specs.push(("other", vec![("x.txt", b"before\n".as_slice())]));
    for i in 0..dir_count {
        specs.push((
            dir_names[i].as_str(),
            vec![("f.txt", file_bodies[i].as_slice())],
        ));
    }
    let dirs: Vec<TestDirSpec<'_>> = specs
        .iter()
        .map(|(name, files)| (*name, files.as_slice()))
        .collect();
    for (d, files) in &dirs {
        fs::create_dir_all(root.join(d)).unwrap();
        for (name, bytes) in *files {
            fs::write(root.join(d).join(name), bytes).unwrap();
        }
    }
    let tree = build_nested_tree(&scratch.fixture.repo, &dirs);
    scratch.save_tree(10, &tree);
    scratch.export().unwrap();

    // Stage a change only in other/x.txt so sub/ (delegated ident) and all 24
    // sibling directories are unchanged.
    fs::write(root.join("other/x.txt"), b"after\n").unwrap();
    scratch.git(&["add", "other/x.txt"]);
    let staged_tree = git_write_tree(&scratch);

    let git = Git::find(&root).unwrap();
    let cfg = config::read(&git, &scratch.fixture.repo).unwrap();
    let mapping =
        pqvcs_cli_git::git::mapping::load(&scratch.fixture.repo, &scratch.fixture.idx).unwrap();
    let head_hex = String::from_utf8(scratch.git(&["rev-parse", "HEAD"]))
        .unwrap()
        .trim()
        .to_owned();
    let head_commit_id = GitId::new(ObjectFormat::Sha1, &hex::decode(head_hex).unwrap()).unwrap();
    let empty_sync = GitSyncRecord::new(
        cfg.object_format,
        HeadState::Unborn(b"refs/heads/main".to_vec()),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    )
    .unwrap();
    let base_pair = recorded_rescue_base(
        &scratch.fixture.repo,
        &mapping,
        &empty_sync,
        true,
        &head_commit_id,
    )
    .unwrap()
    .expect("exported HEAD should provide a rescue base");

    let sync_id = store(&scratch.fixture.repo, &empty_sync).unwrap();
    let mut marker = empty_marker(sync_id);
    let _ = pqvcs_cli_git::git::objects::take_cat_file_read_counts();
    ensure_rescue(
        &scratch.fixture.repo,
        &mut scratch.fixture.idx,
        &scratch.fixture.device,
        &git,
        &cfg,
        &staged_tree,
        Some((&base_pair.0, &base_pair.1)),
        &mut marker,
    )
    .unwrap();
    let (tree_reads, _blob_reads) = pqvcs_cli_git::git::objects::take_cat_file_read_counts();
    assert!(
        tree_reads < dir_count,
        "expected rescue to reuse all {dir_count} sibling directories (< {dir_count} tree reads), got {tree_reads}"
    );

    let rescued_rev = marker.rescue.expect("rescued revision").revision;
    let rescued_change: Change = load(&scratch.fixture.repo, &rescued_rev).unwrap();
    let expanded = read_nested_tree_file(
        &scratch.fixture.repo,
        &rescued_change.tree,
        &[b"sub", b"id.txt"],
    );
    let expanded_str = String::from_utf8(expanded).unwrap();
    assert!(
        expanded_str.starts_with("$Id: ") && expanded_str.ends_with(" $\n"),
        "expected delegated ident expansion in rescued tree, got: {expanded_str:?}"
    );
}
