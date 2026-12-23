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
    let mut lazy = LazyStatusAttributes::new(repo, &tree, &config);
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
    let attrs = status_attributes(&f.repo, &mut cache, &tree, &config).unwrap();
    assert!(attrs.is_none());
    let path = b"a.txt".to_vec();
    let mut parent = BTreeMap::new();
    parent.insert(path.clone(), file_entry(&f.repo, b"a\n"));
    let mut current = BTreeMap::new();
    current.insert(path, file_entry(&f.repo, b"a\r\n"));
    let mut lazy = LazyStatusAttributes::new(&f.repo, &tree, &config);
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
        config: Box::new(test_config(AutoCrlf::False)),
        state: GitState {
            head: HeadState::Attached(branch),
            head_commit: None,
            refs,
            raw_tag_oids: BTreeMap::new(),
        },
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

    // Clean working copy: no changes -> attributes are never loaded.
    let empty = BTreeMap::new();
    let mut lazy = LazyStatusAttributes::new(&f.repo, &tree, &config);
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
    let mut lazy = LazyStatusAttributes::new(&f.repo, &tree, &config);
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
    let mut lazy = LazyStatusAttributes::new(&f.repo, &tree, &config);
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
        config: Box::new(test_config(AutoCrlf::False)),
        state: GitState {
            head: HeadState::Attached(branch),
            head_commit: None,
            refs,
            raw_tag_oids: BTreeMap::new(),
        },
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
fn prepare_and_collect_status_flattens_once_and_matches_uncached_text_and_json() {
    use std::fs;

    use pqvcs_kernel::history::{Change, ChangeId, EntryKind, Tree, TreeEntry, View};
    use pqvcs_kernel::object::Blob;

    let mut f = fixture();
    crate::ops::test_support::init(&mut f);

    // Seed a working copy with nested files, an empty-directory marker (must be
    // omitted under EmptyDirs::Omit), and an opaque non-tree Directory entry
    // (must be retained under EmptyDirs::Omit).
    let file_id = file_entry(&f.repo, b"hello\n");
    let empty_dir = f
        .repo
        .store()
        .put(&Tree::empty().encode().unwrap())
        .unwrap();
    let opaque_target = f
        .repo
        .store()
        .put(
            &Blob {
                content: b"not-a-tree".to_vec(),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let nested_tree = f
        .repo
        .store()
        .put(
            &Tree::new(vec![TreeEntry {
                name: b"file.txt".to_vec(),
                kind: EntryKind::File,
                target: file_id.target.clone(),
            }])
            .unwrap()
            .encode()
            .unwrap(),
        )
        .unwrap();
    let root_tree = f
        .repo
        .store()
        .put(
            &Tree::new(vec![
                TreeEntry {
                    name: b"CON.txt".to_vec(),
                    kind: EntryKind::File,
                    target: file_id.target.clone(),
                },
                TreeEntry {
                    name: b"empty_dir".to_vec(),
                    kind: EntryKind::Directory,
                    target: empty_dir.clone(),
                },
                TreeEntry {
                    name: b"nested".to_vec(),
                    kind: EntryKind::Directory,
                    target: nested_tree,
                },
                TreeEntry {
                    name: b"opaque_dir".to_vec(),
                    kind: EntryKind::Directory,
                    target: opaque_target.clone(),
                },
            ])
            .unwrap()
            .encode()
            .unwrap(),
        )
        .unwrap();

    // Materialize the real files on disk so the scan sees a clean working copy
    // while opaque entries (`empty_dir`, `opaque_dir`) are preserved by add_back.
    fs::create_dir_all(f.repo.root().join("nested")).unwrap();
    fs::write(f.repo.root().join("nested/file.txt"), b"hello\n").unwrap();
    fs::write(f.repo.root().join("CON.txt"), b"hello\n").unwrap();

    // Record a root working-copy change (no parents) so collect_status exercises
    // the root-change fallback over `current_entries` in addition to portability,
    // conflicts, submodules, and JSON rendering.
    let wc_change = Change {
        id: ChangeId::random().unwrap(),
        parents: Vec::new(),
        predecessors: Vec::new(),
        tree: root_tree.clone(),
        description: Vec::new(),
        time: 1,
    };
    let wc_rev = f.repo.store().put(&wc_change.encode().unwrap()).unwrap();
    let view = View::new(wc_rev.clone(), Vec::new()).unwrap();
    crate::ops::record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::SNAPSHOT,
        &view,
        &[wc_rev],
        None,
    )
    .unwrap();

    let key_dir = crate::ops::test_support::TestDir::new();
    let key_store = KeyStore::file(key_dir.0.clone());

    // 1. Clean prepare + collect_status must flatten only once.
    crate::wc::tree::reset_flatten_count();
    let (report, mut cached_bridge) =
        crate::commands::prepare(&f.repo, &mut f.idx, &f.device, &key_store, &[]).unwrap();
    assert!(report.op.is_none());
    let cached_entries = cached_bridge
        .flat_tree(&root_tree)
        .expect("prepare must cache the post-scan flat tree");
    assert!(
        !cached_entries.contains_key(&b"empty_dir"[..]),
        "empty-directory marker must be omitted from cached flat tree"
    );
    assert_eq!(
        cached_entries.get(&b"opaque_dir"[..]),
        Some(&Entry {
            kind: EntryKind::Directory,
            target: opaque_target.clone(),
        }),
        "opaque non-tree Directory entry must be retained in cached flat tree"
    );
    let cached_status =
        collect_status(&f.repo, &f.idx, &report, &mut cached_bridge, Vec::new()).unwrap();
    assert_eq!(
        crate::wc::tree::flatten_count(),
        1,
        "clean prepare + collect_status must flatten the working-copy tree only once"
    );

    // 2. Uncached collect_status (empty BridgeContext) must produce identical text and JSON.
    crate::wc::tree::reset_flatten_count();
    let mut uncached_bridge = BridgeContext::default();
    let uncached_status =
        collect_status(&f.repo, &f.idx, &report, &mut uncached_bridge, Vec::new()).unwrap();
    assert_eq!(
        crate::wc::tree::flatten_count(),
        1,
        "uncached collect_status must fall back to TreeCache::flatten"
    );

    let cached_text = status_render::render_status_text(&cached_status, Style::plain());
    let uncached_text = status_render::render_status_text(&uncached_status, Style::plain());
    assert_eq!(cached_text, uncached_text);
    assert!(
        !cached_text.contains("empty_dir"),
        "empty_dir must be omitted:\n{cached_text}"
    );
    assert!(
        cached_text.contains("  added opaque_dir\n"),
        "opaque non-tree directory must be retained:\n{cached_text}"
    );
    assert!(
        cached_text.contains("  added nested/file.txt\n"),
        "nested file must be present:\n{cached_text}"
    );
    assert!(
        cached_text.contains("  CON.txt:"),
        "portability warning must be preserved:\n{cached_text}"
    );

    let cached_json = status_json::render_status_json(&cached_status);
    let uncached_json = status_json::render_status_json(&uncached_status);
    assert_eq!(cached_json, uncached_json);

    // 3. Dirty prepare + collect_status also caches the new root tree and flattens once.
    fs::write(f.repo.root().join("nested/added.txt"), b"new\n").unwrap();
    crate::wc::tree::reset_flatten_count();
    let (dirty_report, mut dirty_bridge) =
        crate::commands::prepare(&f.repo, &mut f.idx, &f.device, &key_store, &[]).unwrap();
    assert!(dirty_report.op.is_some());
    let dirty_cached = collect_status(
        &f.repo,
        &f.idx,
        &dirty_report,
        &mut dirty_bridge,
        Vec::new(),
    )
    .unwrap();
    assert_eq!(
        crate::wc::tree::flatten_count(),
        1,
        "dirty prepare + collect_status must flatten only once"
    );
    let mut dirty_uncached_bridge = BridgeContext::default();
    let dirty_uncached = collect_status(
        &f.repo,
        &f.idx,
        &dirty_report,
        &mut dirty_uncached_bridge,
        Vec::new(),
    )
    .unwrap();
    assert_eq!(
        status_render::render_status_text(&dirty_cached, Style::plain()),
        status_render::render_status_text(&dirty_uncached, Style::plain()),
    );
    assert_eq!(
        status_json::render_status_json(&dirty_cached),
        status_json::render_status_json(&dirty_uncached),
    );
}
