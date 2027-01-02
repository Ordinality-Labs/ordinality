//! Unit tests for active branch header, revision descriptions, escaping,
//! color invariants, JSON upstream tracking, and read-only fast-path behavior
//! in `ord status`.

use std::collections::BTreeMap;

use pqvcs_cli_core::head::{self, LocalHead};
use pqvcs_cli_git::git::remotes::BranchUpstream;
use pqvcs_cli_runtime::term::{strip_ansi, Presentation, Style};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{GitId, HeadState, ObjectFormat};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use super::{
    revision_full, revision_prefix, status_json, status_render, status_to_writer, GitConfig,
    GitObservation, GitState, Repo, StatusArgs, StatusReport,
};
use crate::commands::RunContext;
use crate::ops::test_support::{fixture, init, TestDir};
use crate::repo::LockMode;

fn base_report() -> StatusReport {
    let parent_id = ObjectId::of_encoded(HashAlgorithm::Sha384, b"parent-rev");
    StatusReport {
        branch: Some(b"feature/status".to_vec()),
        working_copy: "ord-change:abcd1234ef567890".to_owned(),
        working_copy_prefix: "ord-chan".to_owned(),
        working_copy_description: b"wip: add header\r\nsecond line ignored".to_vec(),
        parent: Some(revision_full(&parent_id)),
        parent_prefix: Some(revision_prefix(&parent_id)),
        parent_description: Some(b"initial commit\nbody details".to_vec()),
        git: None,
        bisect: None,
        rebase: None,
        changes: vec![],
        conflicts: vec![],
        unmaterialized: vec![],
        pending: vec![],
        too_large: vec![],
        submodules: vec![],
        lfs_missing: vec![],
        rescues: vec![],
        portability: vec![],
        warnings: vec![],
    }
}

fn render_json(report: &StatusReport) -> String {
    let mut buf = Vec::new();
    status_json::write_status_json(&mut buf, report).unwrap();
    String::from_utf8(buf).unwrap()
}

#[test]
fn standalone_attached_header_renders_branch_and_single_line_descriptions() {
    let report = base_report();
    let plain = status_render::render_status_text(&report, Style::plain());
    let colored = status_render::render_status_text(&report, Style::colored());

    assert_eq!(strip_ansi(&colored), plain);
    assert!(!plain.contains('\x1b'), "{plain:?}");

    let lines: Vec<&str> = plain.lines().collect();
    assert_eq!(lines.first().copied(), Some("branch: feature/status"));
    assert!(
        lines
            .get(1)
            .is_some_and(|l| l.starts_with("working copy: ") && l.ends_with(" wip: add header")),
        "{plain}"
    );
    assert!(
        lines
            .get(2)
            .is_some_and(|l| l.starts_with("parent: sha384:") && l.ends_with(" initial commit")),
        "{plain}"
    );
    assert!(!plain.contains("second line ignored"), "{plain}");
    assert!(!plain.contains("body details"), "{plain}");
    assert!(!plain.contains('\r'), "{plain:?}");
}

#[test]
fn standalone_detached_and_empty_descriptions_render_placeholders_and_omit_branch() {
    let mut report = base_report();
    report.branch = None;
    report.working_copy_description = b"\r\nsecond line".to_vec();
    report.parent_description = Some(Vec::new());

    let plain = status_render::render_status_text(&report, Style::plain());
    let colored = status_render::render_status_text(&report, Style::colored());

    assert_eq!(strip_ansi(&colored), plain);
    assert!(!plain.contains("branch:"), "{plain}");
    let lines: Vec<&str> = plain.lines().collect();
    assert!(
        lines
            .first()
            .is_some_and(|l| l.starts_with("working copy: ") && l.ends_with(" (no description)")),
        "{plain}"
    );
    assert!(
        lines
            .get(1)
            .is_some_and(|l| l.starts_with("parent: sha384:") && l.ends_with(" (no description)")),
        "{plain}"
    );

    // When there is no parent, `parent: none` stays unchanged.
    report.parent = None;
    report.parent_prefix = None;
    report.parent_description = None;
    let no_parent_plain = status_render::render_status_text(&report, Style::plain());
    let no_parent_colored = status_render::render_status_text(&report, Style::colored());
    assert_eq!(strip_ansi(&no_parent_colored), no_parent_plain);
    assert!(
        no_parent_plain.contains("\nparent: none\n"),
        "{no_parent_plain}"
    );
}

#[test]
fn colocated_header_omits_top_branch_preserves_git_section_and_shows_descriptions() {
    let head_id = GitId::new(ObjectFormat::Sha1, &[0xab; 20]).unwrap();
    let branch_ref = b"refs/heads/main".to_vec();
    let mut refs = BTreeMap::new();
    refs.insert(branch_ref.clone(), head_id);
    let rev = ObjectId::of_encoded(HashAlgorithm::Sha384, b"wc-rev");
    let view = View::new(rev, vec![]).unwrap();
    let observation = GitObservation::Active {
        config: Box::new(GitConfig::default()),
        state: GitState {
            head: HeadState::Attached(branch_ref),
            head_commit: None,
            refs,
            raw_tag_oids: BTreeMap::new(),
            skipped_non_commit_tags: Vec::new(),
        },
        upstream: Some(Box::new(BranchUpstream {
            name: b"origin/main".to_vec(),
            full_ref: b"refs/remotes/origin/main".to_vec(),
            ahead: 2,
            behind: 1,
            gone: false,
        })),
        operation: None,
        sparse: vec![],
        pending_index: false,
    };

    let mut report = base_report();
    report.branch = Some(b"main".to_vec());
    report.git = Some((observation, view));

    let plain = status_render::render_status_text(&report, Style::plain());
    let colored = status_render::render_status_text(&report, Style::colored());
    assert_eq!(strip_ansi(&colored), plain);

    let lines: Vec<&str> = plain.lines().collect();
    assert!(
        lines
            .first()
            .is_some_and(|l| l.starts_with("working copy: ") && l.ends_with(" wip: add header")),
        "colocated status must not print top-level branch line: {plain}"
    );
    assert!(
        lines
            .get(1)
            .is_some_and(|l| l.starts_with("parent: sha384:") && l.ends_with(" initial commit")),
        "{plain}"
    );
    assert!(
        plain.contains("git:\n  branch: main (tracking origin/main, ahead 2, behind 1)\n"),
        "{plain}"
    );
}

#[test]
fn control_characters_in_branch_descriptions_and_upstream_are_escaped_in_text_and_json() {
    let head_id = GitId::new(ObjectFormat::Sha1, &[0xcd; 20]).unwrap();
    let branch_ref = b"refs/heads/feat\x1b[31mred".to_vec();
    let mut refs = BTreeMap::new();
    refs.insert(branch_ref.clone(), head_id);
    let rev = ObjectId::of_encoded(HashAlgorithm::Sha384, b"wc-rev");
    let view = View::new(rev, vec![]).unwrap();

    // Standalone escaping test
    let mut standalone = base_report();
    standalone.branch = Some(b"feat\x1b[31mred".to_vec());
    standalone.working_copy_description = b"wc\x1b[32mgreen\x07".to_vec();
    standalone.parent_description = Some(b"parent\x1b[33myellow".to_vec());

    let plain = status_render::render_status_text(&standalone, Style::plain());
    let colored = status_render::render_status_text(&standalone, Style::colored());
    assert_eq!(strip_ansi(&colored), plain);
    assert!(!plain.contains('\x1b'), "{plain:?}");
    assert!(plain.contains("branch: feat\\x1b[31mred\n"), "{plain}");
    assert!(plain.contains("wc\\x1b[32mgreen\\x07\n"), "{plain}");
    assert!(plain.contains("parent\\x1b[33myellow\n"), "{plain}");

    // Colocated JSON with upstream containing control characters
    let observation = GitObservation::Active {
        config: Box::new(GitConfig::default()),
        state: GitState {
            head: HeadState::Attached(branch_ref),
            head_commit: None,
            refs,
            raw_tag_oids: BTreeMap::new(),
            skipped_non_commit_tags: Vec::new(),
        },
        upstream: Some(Box::new(BranchUpstream {
            name: b"origin/up\x1bname".to_vec(),
            full_ref: b"refs/remotes/origin/up\x1bname".to_vec(),
            ahead: 3,
            behind: 4,
            gone: true,
        })),
        operation: None,
        sparse: vec![],
        pending_index: false,
    };
    let mut colocated = standalone;
    colocated.git = Some((observation, view));

    let json = render_json(&colocated);
    assert!(
        !json.contains('\x1b'),
        "JSON must emit zero ANSI bytes: {json}"
    );
    assert!(
        json.contains(r#""branch":"feat\\x1b[31mred""#),
        "missing escaped branch in JSON: {json}"
    );
    assert!(
        json.contains(r#""working_copy_description":"wc\\x1b[32mgreen\\x07""#),
        "missing escaped working_copy_description in JSON: {json}"
    );
    assert!(
        json.contains(r#""parent_description":"parent\\x1b[33myellow""#),
        "missing escaped parent_description in JSON: {json}"
    );
    assert!(
        json.contains(
            r#""upstream":{"name":"origin/up\\x1bname","full_ref":"refs/remotes/origin/up\\x1bname","ahead":3,"behind":4,"gone":true}"#
        ),
        "missing escaped git.upstream object in JSON: {json}"
    );
}

#[test]
fn json_emits_null_branch_parent_description_and_upstream_when_absent() {
    let head_id = GitId::new(ObjectFormat::Sha1, &[0xef; 20]).unwrap();
    let rev = ObjectId::of_encoded(HashAlgorithm::Sha384, b"wc-rev");
    let view = View::new(rev, vec![]).unwrap();
    let observation = GitObservation::Active {
        config: Box::new(GitConfig::default()),
        state: GitState {
            head: HeadState::Detached(head_id),
            head_commit: None,
            refs: BTreeMap::new(),
            raw_tag_oids: BTreeMap::new(),
            skipped_non_commit_tags: Vec::new(),
        },
        upstream: None,
        operation: None,
        sparse: vec![],
        pending_index: false,
    };

    let mut report = base_report();
    report.branch = None;
    report.working_copy_description = Vec::new();
    report.parent = None;
    report.parent_prefix = None;
    report.parent_description = None;
    report.git = Some((observation, view));

    let json = render_json(&report);
    assert!(!json.contains('\x1b'));
    assert!(json.contains(r#""branch":null"#), "{json}");
    assert!(json.contains(r#""working_copy_description":"""#), "{json}");
    assert!(json.contains(r#""parent":null"#), "{json}");
    assert!(json.contains(r#""parent_description":null"#), "{json}");
    assert!(json.contains(r#""upstream":null"#), "{json}");
}

#[test]
fn read_only_fast_path_reports_branch_and_descriptions_across_default_no_snapshot_and_json() {
    let mut f = fixture();
    init(&mut f);
    let root = f.repo.root().to_path_buf();
    let key_dir = TestDir::new();
    let key_store_path = key_dir.0.join("keys");
    let key_store = pqvcs_keystore::KeyStore::file(key_store_path.clone());
    let verified = crate::keys::ensure_key_store_outside_repo(&root, &key_store).unwrap();

    // Create a parent commit with a description and attach a branch to it, then
    // point working copy at a child change with its own description.
    let empty_tree = f
        .repo
        .store()
        .put(&Tree::empty().encode().unwrap())
        .unwrap();
    let parent_change = Change {
        id: ChangeId::random().unwrap(),
        parents: vec![],
        predecessors: vec![],
        tree: empty_tree.clone(),
        description: b"parent summary\nmore parent detail".to_vec(),
        time: 1,
    };
    let parent_rev = f
        .repo
        .store()
        .put(&parent_change.encode().unwrap())
        .unwrap();
    let wc_change = Change {
        id: ChangeId::random().unwrap(),
        parents: vec![parent_rev.clone()],
        predecessors: vec![],
        tree: empty_tree,
        description: b"working summary\r\nmore wc detail".to_vec(),
        time: 2,
    };
    let wc_rev = f.repo.store().put(&wc_change.encode().unwrap()).unwrap();
    let view = View::new(wc_rev.clone(), vec![(b"topic/demo".to_vec(), parent_rev)]).unwrap();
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
    head::replace(&f.repo, &LocalHead::Attached(b"topic/demo".to_vec())).unwrap();

    let _ = crate::commands::prepare_for_status(&f.repo, &mut f.idx, &f.device, &verified).unwrap();
    let ops_before = f.idx.ops().len();
    drop(f.idx);
    drop(f.repo);

    std::thread::sleep(std::time::Duration::from_millis(5));
    let ctx = RunContext::resolve_from(&root, &[], None)
        .unwrap()
        .with_presentation(Presentation::plain())
        .with_key_store_dir(&key_store_path);
    let mut warmup = Vec::new();
    status_to_writer(&StatusArgs::default(), &ctx, &mut warmup).unwrap();

    let lock_info = root.join(".ord").join("lock.info");
    let _ = std::fs::remove_file(&lock_info);
    let _reader = Repo::open(&root, LockMode::Read).unwrap();

    // 1. Default status on clean repo (read-only fast path).
    let mut default_out = Vec::new();
    status_to_writer(&StatusArgs::default(), &ctx, &mut default_out).unwrap();
    let default_text = String::from_utf8(default_out).unwrap();
    assert!(
        default_text.starts_with("branch: topic/demo\n"),
        "{default_text}"
    );
    assert!(default_text.contains("working summary\n"), "{default_text}");
    assert!(default_text.contains("parent summary\n"), "{default_text}");
    assert!(
        !lock_info.exists(),
        "default fast path must not write lock.info"
    );

    // 2. --no-snapshot mode.
    let mut no_snap_out = Vec::new();
    status_to_writer(&StatusArgs { no_snapshot: true }, &ctx, &mut no_snap_out).unwrap();
    let no_snap_text = String::from_utf8(no_snap_out).unwrap();
    assert_eq!(no_snap_text, default_text);
    assert!(
        !lock_info.exists(),
        "--no-snapshot must not write lock.info"
    );

    // 3. --json mode.
    let json_ctx = ctx.with_json(true);
    let mut json_out = Vec::new();
    status_to_writer(&StatusArgs::default(), &json_ctx, &mut json_out).unwrap();
    let json_text = String::from_utf8(json_out).unwrap();
    assert!(!json_text.contains('\x1b'));
    assert!(
        json_text.contains(r#""branch":"topic/demo""#),
        "{json_text}"
    );
    assert!(
        json_text
            .contains(r#""working_copy_description":"working summary\\x0d\\x0amore wc detail""#),
        "{json_text}"
    );
    assert!(
        json_text.contains(r#""parent_description":"parent summary\\x0amore parent detail""#),
        "{json_text}"
    );
    assert!(json_text.contains(r#""git":null"#), "{json_text}");
    assert!(
        !lock_info.exists(),
        "--json fast path must not write lock.info"
    );

    let idx = crate::commands::open_index_read_only(&_reader).unwrap();
    assert_eq!(idx.ops().len(), ops_before);
}
