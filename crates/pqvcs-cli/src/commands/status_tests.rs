use pqvcs_kernel::git::{GitId, ObjectFormat};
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
    changes[0].render()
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
    let attrs = status_attributes(&f.repo, &tree, &config).unwrap();
    assert!(attrs.is_none());
    let path = b"a.txt".to_vec();
    let mut parent = BTreeMap::new();
    parent.insert(path.clone(), file_entry(&f.repo, b"a\n"));
    let mut current = BTreeMap::new();
    current.insert(path, file_entry(&f.repo, b"a\r\n"));
    let mut lazy = LazyStatusAttributes::new(&f.repo, &tree, &config);
    let changes = changed_paths(&f.repo, &parent, &current, Some(&mut lazy)).unwrap();
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].render(), "  modified a.txt (line endings only)");
}

#[test]
fn git_section_escapes_refs_paths_and_reports_git_state() {
    let f = fixture();
    let id = GitId::new(ObjectFormat::Sha1, &[0xab; 20]).unwrap();
    let branch = b"refs/heads/fe\x1bature".to_vec();
    let mut refs = BTreeMap::new();
    refs.insert(branch.clone(), id.clone());
    let parked_ref = b"refs/sor/parked/main/1".to_vec();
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
            refs,
            raw_tag_oids: BTreeMap::new(),
        },
        operation: Some("rebase"),
        sparse: vec![b"sparse\x1bpath".to_vec()],
        pending_index: true,
        upstream: None,
    };
    let mut out = String::new();
    render_git_section(&mut out, &observation, &view);
    assert!(out.contains("git:\n"), "{out}");
    assert!(out.contains("  branch: fe\\x1bature\n"), "{out}");
    assert!(out.contains("  HEAD: abababababab\n"), "{out}");
    assert!(
        out.contains("  parked branch parked:main:1: refs/sor/parked/main/1 abababababab\n"),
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
        use rustix::fs::{mkfifoat, Mode, CWD};
        use std::os::unix::fs::symlink;

        mkfifoat(CWD, &path, Mode::RUSR | Mode::WUSR).unwrap();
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
    assert_eq!(changes[0].render(), "  modified a.txt");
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
        changes[0].render(),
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
