use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{GitId, ObjectFormat};
use pqvcs_kernel::history::{Change, Conflict, Tree};
use pqvcs_kernel::object::Blob;

use super::*;
use crate::git::config::{AutoCrlf, Eol, RefStorage};
use crate::ops::test_support::fixture;

fn test_config(autocrlf: AutoCrlf) -> GitConfig {
    GitConfig {
        autocrlf,
        eol: Eol::Native,
        symlinks: true,
        ignorecase: false,
        name: None,
        email: None,
        excludes_file: None,
        attributes_file: None,
        object_format: ObjectFormat::Sha1,
        ref_storage: RefStorage::Files,
        sparse_checkout: false,
        worktree: None,
        bare: false,
        filters: std::collections::BTreeMap::new(),
    }
}

fn file_entry(repo: &Repo, bytes: &[u8]) -> Entry {
    let blob = Blob {
        content: bytes.to_vec(),
    };
    Entry {
        kind: EntryKind::File,
        target: repo.store().put(&blob.encode().unwrap()).unwrap(),
    }
}

fn modification_render(repo: &Repo, before: &[u8], after: &[u8], autocrlf: AutoCrlf) -> String {
    let path = b"a.txt".to_vec();
    let mut parent = BTreeMap::new();
    parent.insert(path.clone(), file_entry(repo, before));
    let mut current = BTreeMap::new();
    current.insert(path, file_entry(repo, after));
    let config = test_config(autocrlf);
    let tree = repo.store().put(&Tree::empty().encode().unwrap()).unwrap();
    let git_dir = repo.root().join(".git");
    let mut lazy = LazyStatusAttributes::new(repo, &git_dir, &tree, &config);
    let changes = changed_paths(repo, &parent, &current, Some(&mut lazy)).unwrap();
    assert_eq!(changes.len(), 1);
    changes[0].render(Style::plain())
}

#[test]
fn exact_git_clean_conversion_marks_crlf_only_changes_in_both_directions() {
    let f = fixture();
    for (before, after) in [(&b"a\n"[..], &b"a\r\n"[..]), (&b"a\r\n"[..], &b"a\n"[..])] {
        assert_eq!(
            modification_render(&f.repo, before, after, AutoCrlf::True),
            "  modified a.txt (line endings only (Git sees no change))"
        );
    }
    assert_eq!(
        modification_render(&f.repo, b"a\n", b"a\r\n", AutoCrlf::False),
        "  modified a.txt (line endings only)"
    );
    assert_eq!(
        modification_render(&f.repo, b"a\nx", b"a\r\ny", AutoCrlf::True),
        "  modified a.txt"
    );
}

#[test]
fn unreadable_attributes_file_keeps_plain_line_endings_label() {
    let f = fixture();
    std::fs::create_dir(f.repo.root().join("attrs-dir")).unwrap();
    let mut config = test_config(AutoCrlf::True);
    config.attributes_file = Some("attrs-dir".into());
    let tree = f
        .repo
        .store()
        .put(&Tree::empty().encode().unwrap())
        .unwrap();
    let mut cache = TreeCache::new(f.repo.store());
    let git_dir = f.repo.root().join(".git");
    let attrs = status_attributes(&f.repo, &git_dir, &mut cache, &tree, &config).unwrap();
    assert!(attrs.is_none());
    let path = b"a.txt".to_vec();
    let mut parent = BTreeMap::new();
    parent.insert(path.clone(), file_entry(&f.repo, b"a\n"));
    let mut current = BTreeMap::new();
    current.insert(path, file_entry(&f.repo, b"a\r\n"));
    let mut lazy = LazyStatusAttributes::new(&f.repo, &git_dir, &tree, &config);
    let changes = changed_paths(&f.repo, &parent, &current, Some(&mut lazy)).unwrap();
    assert_eq!(changes.len(), 1);
    assert_eq!(
        changes[0].render(Style::plain()),
        "  modified a.txt (line endings only)"
    );
}

#[test]
fn git_section_escapes_refs_paths_and_reports_git_state() {
    let f = fixture();
    let id = GitId::new(ObjectFormat::Sha1, &[0xab; 20]).unwrap();
    let branch = b"refs/heads/fe\x1bature".to_vec();
    let mut refs = BTreeMap::new();
    refs.insert(branch.clone(), id.clone());
    let parked_ref = b"refs/ord/parked/main/1".to_vec();
    refs.insert(parked_ref.clone(), id.clone());
    let revision = ObjectId::of_encoded(f.repo.config().hash, b"revision");
    let view = View::new(
        revision.clone(),
        vec![(b"parked:main:1".to_vec(), revision)],
    )
    .unwrap();
    let observation = GitObservation::Active {
        git_dir: f.repo.root().join(".git"),
        config: Box::new(test_config(AutoCrlf::False)),
        state: Box::new(GitState {
            head: HeadState::Attached(branch),
            head_commit: None,
            refs,
            raw_tag_oids: BTreeMap::new(),
        }),
        operation: Some("rebase"),
        sparse: vec![b"sparse\x1bpath".to_vec()],
        pending_index: true,
        upstream: None,
    };
    let mut out = String::new();
    render_git_section(
        &mut out,
        &observation,
        &view,
        &HashMap::new(),
        Style::plain(),
    );
    assert!(out.contains("git:\n"), "{out}");
    assert!(out.contains("  branch: fe\\x1bature\n"), "{out}");
    assert!(out.contains("  HEAD: abababababab\n"), "{out}");
    assert!(
        out.contains("  parked branch parked:main:1: refs/ord/parked/main/1 abababababab\n"),
        "{out}"
    );
    assert!(out.contains("  index update: pending"), "{out}");
    assert!(out.contains("  git rebase in progress\n"), "{out}");
    assert!(out.contains("    sparse\\x1bpath\n"), "{out}");
    assert!(out
        .bytes()
        .all(|b| b == b'\n' || (0x20..=0x7e).contains(&b)));
}

#[test]
fn pending_index_update_rejects_oversized_and_non_regular_files() {
    let f = fixture();
    let path = f.repo.dir().join("git").join("export-pending");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();

    assert!(!pending_index_update(&f.repo).unwrap());

    std::fs::File::create(&path)
        .unwrap()
        .set_len(MAX_EXPORT_MARKER_BYTES + 1)
        .unwrap();
    assert!(matches!(
        pending_index_update(&f.repo),
        Err(CliError::GitData(_))
    ));
    std::fs::remove_file(&path).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        crate::mkfifo_for_test(&path, "0600");
        assert!(matches!(
            pending_index_update(&f.repo),
            Err(CliError::GitData(_))
        ));
        std::fs::remove_file(&path).unwrap();

        symlink("/dev/null", &path).unwrap();
        assert!(matches!(
            pending_index_update(&f.repo),
            Err(CliError::GitData(_))
        ));
        std::fs::remove_file(&path).unwrap();
    }
}

#[test]
fn render_status_handles_clean_dirty_empty_dirs_conflicts_portability_and_rescues() {
    use pqvcs_kernel::history::{ChangeId, ConflictOrigin, ConflictSide, TreeEntry};
    use pqvcs_kernel::store::ObjectStore;

    use crate::ops::test_support::init;
    use crate::wc::tree::build_tree;

    let mut f = fixture();
    init(&mut f);

    let empty_dir = f
        .repo
        .store()
        .put(&Tree::empty().encode().unwrap())
        .unwrap();
    let file_v1 = file_entry(&f.repo, b"v1\n");
    let file_v2 = file_entry(&f.repo, b"v2\n");
    let conflict_obj = Conflict {
        origin: ConflictOrigin::from_code(1).unwrap(),
        base: ConflictSide::entry(EntryKind::File, file_v1.target.clone()),
        current: ConflictSide::entry(EntryKind::File, file_v1.target.clone()),
        other: ConflictSide::entry(EntryKind::File, file_v2.target.clone()),
    };
    let conflict_id = f.repo.store().put(&conflict_obj.encode().unwrap()).unwrap();

    let mut parent_flat = BTreeMap::new();
    parent_flat.insert(b"kept.txt".to_vec(), file_v1.clone());
    parent_flat.insert(b"removed.txt".to_vec(), file_v1.clone());
    parent_flat.insert(
        b"opaque_empty".to_vec(),
        Entry {
            kind: EntryKind::Directory,
            target: empty_dir.clone(),
        },
    );
    let parent_tree = build_tree(f.repo.store(), &parent_flat).unwrap();

    let parent_change = Change {
        id: ChangeId::random().unwrap(),
        parents: Vec::new(),
        predecessors: Vec::new(),
        tree: parent_tree.clone(),
        description: b"parent".to_vec(),
        time: 1,
    };
    let parent_rev = f
        .repo
        .store()
        .put(&parent_change.encode().unwrap())
        .unwrap();

    // Clean working copy: current tree equals parent tree.
    let wc_id = ChangeId::random().unwrap();
    let clean_wc = Change {
        id: wc_id,
        parents: vec![parent_rev.clone()],
        predecessors: Vec::new(),
        tree: parent_tree.clone(),
        description: Vec::new(),
        time: 2,
    };
    let clean_rev = f.repo.store().put(&clean_wc.encode().unwrap()).unwrap();
    let clean_view = View::new(clean_rev.clone(), Vec::new()).unwrap();
    crate::ops::record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::SNAPSHOT,
        &clean_view,
        &[clean_rev],
        None,
    )
    .unwrap();

    let report = scan::SnapshotReport::default();
    let mut bridge = BridgeContext::default();
    bridge.set_wc_state(WcState::new(0));
    let clean_text = render_status(&f.repo, &f.idx, &report, &mut bridge, Style::plain()).unwrap();
    assert!(clean_text.contains("changes: none\n"), "{clean_text}");

    // Dirty working copy with modified, added, deleted, conflict, portability warning,
    // and an added opaque empty dir (which must be omitted under EmptyDirs::Omit).
    let mut dirty_flat = BTreeMap::new();
    dirty_flat.insert(b"kept.txt".to_vec(), file_v2.clone());
    dirty_flat.insert(b"CON.txt".to_vec(), file_v1.clone());
    dirty_flat.insert(
        b"conflicted.txt".to_vec(),
        Entry {
            kind: EntryKind::Conflict,
            target: conflict_id,
        },
    );
    dirty_flat.insert(
        b"new_empty".to_vec(),
        Entry {
            kind: EntryKind::Directory,
            target: empty_dir,
        },
    );
    let dirty_tree = build_tree(f.repo.store(), &dirty_flat).unwrap();
    let dirty_wc = Change {
        id: wc_id,
        parents: vec![parent_rev],
        predecessors: Vec::new(),
        tree: dirty_tree,
        description: Vec::new(),
        time: 3,
    };
    let dirty_rev = f.repo.store().put(&dirty_wc.encode().unwrap()).unwrap();
    let dirty_view = View::new(dirty_rev.clone(), Vec::new()).unwrap();
    crate::ops::record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::SNAPSHOT,
        &dirty_view,
        std::slice::from_ref(&dirty_rev),
        None,
    )
    .unwrap();

    // Also record a RESCUE operation relative to dirty_view.
    let rescue_tree = f
        .repo
        .store()
        .put(
            &Tree::new(vec![TreeEntry {
                name: b"rescued.txt".to_vec(),
                kind: EntryKind::File,
                target: file_v2.target,
            }])
            .unwrap()
            .encode()
            .unwrap(),
        )
        .unwrap();
    let rescue_change = Change {
        id: ChangeId::random().unwrap(),
        parents: Vec::new(),
        predecessors: Vec::new(),
        tree: rescue_tree,
        description: b"rescue".to_vec(),
        time: 4,
    };
    let rescue_rev = f
        .repo
        .store()
        .put(&rescue_change.encode().unwrap())
        .unwrap();
    crate::ops::record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::RESCUE,
        &dirty_view,
        &[rescue_rev],
        None,
    )
    .unwrap();

    let dirty_text = render_status(&f.repo, &f.idx, &report, &mut bridge, Style::plain()).unwrap();
    assert!(dirty_text.contains("  added CON.txt\n"), "{dirty_text}");
    assert!(
        dirty_text.contains("  added conflicted.txt\n"),
        "{dirty_text}"
    );
    assert!(dirty_text.contains("  modified kept.txt\n"), "{dirty_text}");
    assert!(
        dirty_text.contains("  deleted removed.txt\n"),
        "{dirty_text}"
    );
    assert!(
        !dirty_text.contains("opaque_empty") && !dirty_text.contains("new_empty"),
        "empty dirs must be omitted under EmptyDirs::Omit:\n{dirty_text}"
    );
    assert!(dirty_text.contains("conflicts:\n"), "{dirty_text}");
    assert!(dirty_text.contains("  conflicted.txt ("), "{dirty_text}");
    assert!(
        dirty_text.contains("portability warnings:\n"),
        "{dirty_text}"
    );
    assert!(dirty_text.contains("  CON.txt:"), "{dirty_text}");
    assert!(dirty_text.contains("rescues:\n"), "{dirty_text}");
    assert!(
        dirty_text.contains("  rescued 5 files into "),
        "{dirty_text}"
    );
}

#[test]
fn lazy_status_attributes_skips_tree_walk_unless_line_ending_only_change() {
    let f = fixture();
    let config = test_config(AutoCrlf::True);
    let tree = f
        .repo
        .store()
        .put(&Tree::empty().encode().unwrap())
        .unwrap();

    let git_dir = f.repo.root().join(".git");

    // Clean working copy: no changes -> attributes are never loaded.
    let empty = BTreeMap::new();
    let mut lazy = LazyStatusAttributes::new(&f.repo, &git_dir, &tree, &config);
    let changes = changed_paths(&f.repo, &empty, &empty, Some(&mut lazy)).unwrap();
    assert!(changes.is_empty());
    assert!(
        lazy.loaded.is_none(),
        "clean status must not load Git attributes"
    );

    // Non-line-ending modification -> attributes are still never loaded.
    let path = b"a.txt".to_vec();
    let mut parent = BTreeMap::new();
    parent.insert(path.clone(), file_entry(&f.repo, b"hello\n"));
    let mut current = BTreeMap::new();
    current.insert(path.clone(), file_entry(&f.repo, b"world\n"));
    let mut lazy = LazyStatusAttributes::new(&f.repo, &git_dir, &tree, &config);
    let changes = changed_paths(&f.repo, &parent, &current, Some(&mut lazy)).unwrap();
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].render(Style::plain()), "  modified a.txt");
    assert!(
        lazy.loaded.is_none(),
        "non-line-ending edits must not load Git attributes"
    );

    // Line-ending-only modification -> attributes are loaded lazily.
    let mut crlf_current = BTreeMap::new();
    crlf_current.insert(path, file_entry(&f.repo, b"hello\r\n"));
    let mut lazy = LazyStatusAttributes::new(&f.repo, &git_dir, &tree, &config);
    let changes = changed_paths(&f.repo, &parent, &crlf_current, Some(&mut lazy)).unwrap();
    assert_eq!(changes.len(), 1);
    assert_eq!(
        changes[0].render(Style::plain()),
        "  modified a.txt (line endings only (Git sees no change))"
    );
    assert!(
        lazy.loaded.is_some(),
        "line-ending-only edit should load Git attributes lazily"
    );
}

#[test]
fn render_status_json_emits_minified_cli_v1_envelope() {
    let f = fixture();
    let id = GitId::new(ObjectFormat::Sha1, &[0xab; 20]).unwrap();
    let branch = b"refs/heads/main".to_vec();
    let mut refs = BTreeMap::new();
    refs.insert(branch.clone(), id.clone());
    let revision = ObjectId::of_encoded(f.repo.config().hash, b"revision");
    let view = View::new(revision.clone(), vec![]).unwrap();
    let observation = GitObservation::Active {
        git_dir: f.repo.root().join(".git"),
        config: Box::new(test_config(AutoCrlf::False)),
        state: Box::new(GitState {
            head: HeadState::Attached(branch),
            head_commit: None,
            refs,
            raw_tag_oids: BTreeMap::new(),
        }),
        upstream: None,
        operation: None,
        sparse: vec![],
        pending_index: false,
    };
    let status = StatusReport {
        working_copy: "ord-change:abcd1234ef567890".to_owned(),
        working_copy_prefix: "ord-chan".to_owned(),
        parent: Some(revision_full(&revision)),
        parent_prefix: Some(revision_prefix(&revision)),
        git: Some((observation, view)),
        changes: vec![
            PathChange {
                path: b"added.txt".to_vec(),
                kind: PathChangeKind::Added,
            },
            PathChange {
                path: b"mod.txt".to_vec(),
                kind: PathChangeKind::Modified {
                    line_endings: LineEndings::Only,
                },
            },
        ],
        conflicts: vec![],
        unmaterialized: vec![],
        pending: vec![],
        too_large: vec![],
        submodules: vec![],
        lfs_missing: vec![],
        rescues: vec![],
        portability: vec![],
        warnings: vec![],
    };
    let rendered = status_json::render_status_json(&status);
    assert!(rendered.ends_with('\n'));
    assert!(rendered.starts_with(
        "{\"schema\":\"ordinality.cli.v1\",\"command\":\"status\",\"ok\":true,\"data\":{"
    ));
    assert!(rendered.contains("\"working_copy\":\"ord-change:abcd1234ef567890\""));
    assert!(rendered.contains("{\"path\":\"added.txt\",\"kind\":\"added\"}"));
    assert!(
        rendered.contains("{\"path\":\"mod.txt\",\"kind\":\"modified\",\"line_endings\":\"only\"}")
    );
    assert!(rendered.contains("\"status\":\"active\""));
    assert!(rendered.contains("\"branch\":\"main\""));
}

#[test]
fn line_endings_streams_crlf_and_skips_binary_and_oversized_chunks() {
    use pqvcs_kernel::object::{Chunk, FileManifest};
    use pqvcs_kernel::store::ObjectStore;

    let f = fixture();
    let mut cache = TreeCache::new(f.repo.store());
    let empty_tree = f
        .repo
        .store()
        .put(&Tree::empty().encode().unwrap())
        .unwrap();
    let git_dir = f.repo.root().join(".git");

    // 1. Small text CRLF-only edit (including CRLF split across the 8192-byte buffer boundary).
    let mut boundary_lf = vec![b'x'; 8191];
    boundary_lf.extend_from_slice(b"\ntail\n");
    let mut boundary_crlf = vec![b'x'; 8191];
    boundary_crlf.extend_from_slice(b"\r\ntail\r\n");
    let old_boundary = file_entry(&f.repo, &boundary_lf);
    let new_boundary = file_entry(&f.repo, &boundary_crlf);
    assert_eq!(
        line_endings::line_endings(
            &f.repo,
            &mut cache,
            b"boundary.txt",
            &old_boundary,
            &new_boundary,
            None,
        )
        .unwrap(),
        LineEndings::Only
    );

    // Identical and lone-\r vs \n edge cases return LineEndings::No.
    assert_eq!(
        line_endings::line_endings(
            &f.repo,
            &mut cache,
            b"same.txt",
            &old_boundary,
            &old_boundary,
            None,
        )
        .unwrap(),
        LineEndings::No
    );
    let lone_cr = file_entry(&f.repo, b"a\r");
    let lone_lf = file_entry(&f.repo, b"a\n");
    assert_eq!(
        line_endings::line_endings(&f.repo, &mut cache, b"cr.txt", &lone_cr, &lone_lf, None)
            .unwrap(),
        LineEndings::No
    );

    // 2. GitIgnoresOnly preserved when Git attributes clean the difference.
    let cfg_true = test_config(AutoCrlf::True);
    let mut lazy = LazyStatusAttributes::new(&f.repo, &git_dir, &empty_tree, &cfg_true);
    assert_eq!(
        line_endings::line_endings(
            &f.repo,
            &mut cache,
            b"boundary.txt",
            &old_boundary,
            &new_boundary,
            Some(&mut lazy),
        )
        .unwrap(),
        LineEndings::GitIgnoresOnly
    );

    // 3. Oversized FileManifest (> 1 MiB) returns LineEndings::No without reading any chunk.
    // The chunk ObjectIds are deliberately NOT stored in the ObjectStore: any chunk read would fail.
    let missing_chunk_a = ObjectId::of_encoded(f.repo.config().hash, b"unstored-oversized-a");
    let missing_chunk_b = ObjectId::of_encoded(f.repo.config().hash, b"unstored-oversized-b");
    let oversized_len = line_endings::MAX_LINE_ENDINGS_BYTES + 1;
    let oversized_params = pqvcs_kernel::chunk::ChunkerParams {
        max: 2 * 1024 * 1024,
        ..pqvcs_kernel::chunk::ChunkerParams::default()
    };
    let oversized_old_id = f
        .repo
        .store()
        .put(
            &FileManifest {
                chunker_id: pqvcs_kernel::chunk::CHUNKER_ID.into(),
                params: oversized_params,
                total_length: oversized_len,
                chunks: vec![(missing_chunk_a, oversized_len)],
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let oversized_new_id = f
        .repo
        .store()
        .put(
            &FileManifest {
                chunker_id: pqvcs_kernel::chunk::CHUNKER_ID.into(),
                params: oversized_params,
                total_length: oversized_len,
                chunks: vec![(missing_chunk_b, oversized_len)],
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let oversized_old = Entry {
        kind: EntryKind::File,
        target: oversized_old_id,
    };
    let oversized_new = Entry {
        kind: EntryKind::File,
        target: oversized_new_id,
    };
    assert_eq!(
        line_endings::line_endings(
            &f.repo,
            &mut cache,
            b"huge.bin",
            &oversized_old,
            &oversized_new,
            None,
        )
        .unwrap(),
        LineEndings::No
    );

    // 4. Binary FileManifest (<= 1 MiB) with NUL byte in chunk 0 returns LineEndings::No
    // without reading chunk 1 (chunk 1 is deliberately unstored).
    let bin_chunk_0_old = f
        .repo
        .store()
        .put(
            &Chunk {
                content: b"header\0binary\n".to_vec(),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let bin_chunk_0_new = f
        .repo
        .store()
        .put(
            &Chunk {
                content: b"header\0binary\r\n".to_vec(),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let unstored_tail = ObjectId::of_encoded(f.repo.config().hash, b"unstored-binary-tail");
    let bin_params = pqvcs_kernel::chunk::ChunkerParams {
        min: 1,
        avg: 4096,
        max: 65536,
        ..pqvcs_kernel::chunk::ChunkerParams::default()
    };
    let bin_old_id = f
        .repo
        .store()
        .put(
            &FileManifest {
                chunker_id: pqvcs_kernel::chunk::CHUNKER_ID.into(),
                params: bin_params,
                total_length: 14 + 4096,
                chunks: vec![(bin_chunk_0_old, 14), (unstored_tail.clone(), 4096)],
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let bin_new_id = f
        .repo
        .store()
        .put(
            &FileManifest {
                chunker_id: pqvcs_kernel::chunk::CHUNKER_ID.into(),
                params: bin_params,
                total_length: 15 + 4096,
                chunks: vec![(bin_chunk_0_new, 15), (unstored_tail, 4096)],
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let bin_old = Entry {
        kind: EntryKind::File,
        target: bin_old_id,
    };
    let bin_new = Entry {
        kind: EntryKind::File,
        target: bin_new_id,
    };
    assert_eq!(
        line_endings::line_endings(&f.repo, &mut cache, b"asset.bin", &bin_old, &bin_new, None)
            .unwrap(),
        LineEndings::No
    );
}

#[test]
fn walk_status_tree_portability_matches_portability_warnings() {
    use crate::wc::portable::{portability_warnings, windows_name_problem, Problem};
    use crate::wc::tree::{build_tree, EmptyDirs};

    let f = fixture();
    let blob = file_entry(&f.repo, b"data\n");
    let empty_dir = f
        .repo
        .store()
        .put(&Tree::empty().encode().unwrap())
        .unwrap();

    // `Tree` caps raw component names at 255 bytes, while `windows_name_problem`
    // flags components over 255 UTF-16 code units.
    assert_eq!(
        windows_name_problem("a".repeat(256).as_bytes()),
        Some(Problem::ComponentTooLong)
    );
    let max_component = format!("dir/{}", "a".repeat(255));
    let too_long_path = format!(
        "deep/{}/{}/{}/leaf.txt",
        "x".repeat(80),
        "y".repeat(80),
        "z".repeat(80)
    );

    let mut flat = BTreeMap::new();
    // Normal portable files
    flat.insert(b"ok/file.txt".to_vec(), blob.clone());
    // Case clash: file vs file
    flat.insert(b"README.md".to_vec(), blob.clone());
    flat.insert(b"readme.md".to_vec(), blob.clone());
    // Case clash: losing directory flags nested leaves, but child ReservedName takes precedence
    flat.insert(b"Src/a.rs".to_vec(), blob.clone());
    flat.insert(b"src/b.rs".to_vec(), blob.clone());
    flat.insert(b"src/CON".to_vec(), blob.clone());
    // Empty directory omitted under EmptyDirs::Omit must NOT cause a case clash with sibling file
    flat.insert(
        b"EmptyOnly".to_vec(),
        Entry {
            kind: EntryKind::Directory,
            target: empty_dir,
        },
    );
    flat.insert(b"emptyonly".to_vec(), blob.clone());
    // Reserved names, bad characters, trailing dots/spaces, non-UTF-8, component length, PathTooLong
    flat.insert(b"sub/nul.txt".to_vec(), blob.clone());
    flat.insert(b"bad:char.txt".to_vec(), blob.clone());
    flat.insert(b"trailing.".to_vec(), blob.clone());
    flat.insert(b"space ".to_vec(), blob.clone());
    flat.insert(b"non\xffutf8".to_vec(), blob.clone());
    flat.insert(max_component.into_bytes(), blob.clone());
    flat.insert(too_long_path.into_bytes(), blob.clone());
    // Ordering edge case: '-' (45) < '/' (47) so `foo-bar.` precedes `foo/COM1` in full-path order
    flat.insert(b"foo-bar.".to_vec(), blob.clone());
    flat.insert(b"foo/COM1".to_vec(), blob);

    let root_tree = build_tree(f.repo.store(), &flat).unwrap();

    let mut cache = TreeCache::new(f.repo.store());
    let mut flattened = BTreeMap::new();
    cache
        .flatten(&root_tree, &mut flattened, None, EmptyDirs::Omit)
        .unwrap();
    let tree_paths: Vec<&[u8]> = flattened.keys().map(Vec::as_slice).collect();
    let expected: Vec<(Vec<u8>, _)> = portability_warnings(f.repo.root(), &tree_paths)
        .into_iter()
        .map(|(p, problem)| (p.to_vec(), problem))
        .collect();

    let mut walk_cache = TreeCache::new(f.repo.store());
    let summary = walk_cache
        .walk_status_tree(&root_tree, f.repo.root(), true, |_, _| {})
        .unwrap();

    assert_eq!(summary.portability, expected);
    assert_eq!(
        summary.all_paths,
        flattened.keys().cloned().collect::<Vec<_>>()
    );
}
