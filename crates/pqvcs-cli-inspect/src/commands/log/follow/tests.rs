use std::path::PathBuf;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, EntryKind, Tree, TreeEntry, View};
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use super::super::super::diff::PatchRenderMode;
use super::super::super::log_graph::RenderOptions;
use super::super::{log, GraphStyleArg, Listing, LogArgs, LogFormat, RevisionQuery};
use crate::commands::RunContext;
use crate::error::CliError;
use crate::ops::record;
use crate::ops::test_support::{fixture, init, Fixture};
use crate::term::Presentation;

fn put_blob(store: &dyn ObjectStore, data: &[u8]) -> ObjectId {
    let blob = Blob {
        content: data.to_vec(),
    };
    store.put(&blob.encode().unwrap()).unwrap()
}

fn put_tree(store: &dyn ObjectStore, entries: &[(&[u8], EntryKind, &ObjectId)]) -> ObjectId {
    let mut list: Vec<TreeEntry> = entries
        .iter()
        .map(|(name, kind, target)| TreeEntry {
            name: name.to_vec(),
            kind: *kind,
            target: (*target).clone(),
        })
        .collect();
    list.sort_by(|a, b| a.name.cmp(&b.name));
    let tree = Tree::new(list).unwrap();
    store.put(&tree.encode().unwrap()).unwrap()
}

fn commit(
    f: &mut Fixture,
    parent: &ObjectId,
    tree: &ObjectId,
    desc: &str,
    time: u64,
    id_byte: u8,
) -> ObjectId {
    let change = Change {
        id: ChangeId([id_byte; 16]),
        parents: vec![parent.clone()],
        predecessors: Vec::new(),
        tree: tree.clone(),
        description: desc.as_bytes().to_vec(),
        time,
    };
    let rev = f.repo.store().put(&change.encode().unwrap()).unwrap();
    let view = View::new(rev.clone(), vec![(b"main".to_vec(), rev.clone())]).unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::SNAPSHOT,
        &view,
        std::slice::from_ref(&rev),
        None,
    )
    .unwrap();
    rev
}

fn follow_query<'a>(
    paths: &'a [Vec<Vec<u8>>],
    revision: Option<&'a str>,
    reverse: bool,
    json: bool,
) -> RevisionQuery<'a> {
    RevisionQuery {
        limit: usize::MAX,
        revision,
        revset_aliases: None,
        all: false,
        no_graph: true,
        format: LogFormat::Text,
        render_options: RenderOptions::ascii_plain(),
        grep: None,
        diff_filter: None,
        author: None,
        template: None,
        since_ms: None,
        until_ms: None,
        stat: false,
        name_status: false,
        patch: false,
        no_patch: false,
        patch_mode: PatchRenderMode::Raw,
        whitespace: pqvcs_cli_engine::commands::diff_core::WhitespaceOptions::default(),
        reverse,
        follow: true,
        find_renames: None,
        show_signature: false,
        shortlog: false,
        summary: false,
        numbered: false,
        json,
        paths,
        line_ranges: &[],
    }
}

/// Builds a 3-step chained rename history:
/// r1: create a.rs (6 lines)
/// r2: edit a.rs (+line 7)
/// r3: exact rename a.rs -> b.rs
/// r4: unrelated commit (touches other.txt)
/// r5: fuzzy rename b.rs -> c.rs (+line 8)
/// r6: exact rename c.rs -> d.rs
/// r7: edit d.rs (+line 9)
fn build_chained_rename_fixture() -> (Fixture, Vec<ObjectId>) {
    let mut f = fixture();
    let root = init(&mut f);
    let store = f.repo.store();

    let b1 = put_blob(store, b"l1\nl2\nl3\nl4\nl5\nl6\n");
    let t1 = put_tree(store, &[(b"a.rs", EntryKind::File, &b1)]);
    let r1 = commit(&mut f, &root, &t1, "c1 create a.rs", 1_000, 1);

    let b2 = put_blob(f.repo.store(), b"l1\nl2\nl3\nl4\nl5\nl6\nl7\n");
    let t2 = put_tree(f.repo.store(), &[(b"a.rs", EntryKind::File, &b2)]);
    let r2 = commit(&mut f, &r1, &t2, "c2 edit a.rs", 2_000, 2);

    // Exact rename a.rs -> b.rs
    let t3 = put_tree(f.repo.store(), &[(b"b.rs", EntryKind::File, &b2)]);
    let r3 = commit(&mut f, &r2, &t3, "c3 exact rename a->b", 3_000, 3);

    // Unrelated commit
    let b_other = put_blob(f.repo.store(), b"unrelated\n");
    let t4 = put_tree(
        f.repo.store(),
        &[
            (b"b.rs", EntryKind::File, &b2),
            (b"other.txt", EntryKind::File, &b_other),
        ],
    );
    let r4 = commit(&mut f, &r3, &t4, "c4 unrelated", 4_000, 4);

    // Fuzzy rename b.rs -> c.rs with content edit
    let b5 = put_blob(f.repo.store(), b"l1\nl2\nl3\nl4\nl5\nl6\nl7\nl8\n");
    let t5 = put_tree(
        f.repo.store(),
        &[
            (b"c.rs", EntryKind::File, &b5),
            (b"other.txt", EntryKind::File, &b_other),
        ],
    );
    let r5 = commit(&mut f, &r4, &t5, "c5 fuzzy rename b->c", 5_000, 5);

    // Third chained rename c.rs -> d.rs
    let t6 = put_tree(
        f.repo.store(),
        &[
            (b"d.rs", EntryKind::File, &b5),
            (b"other.txt", EntryKind::File, &b_other),
        ],
    );
    let r6 = commit(&mut f, &r5, &t6, "c6 exact rename c->d", 6_000, 6);

    // Edit d.rs
    let b7 = put_blob(f.repo.store(), b"l1\nl2\nl3\nl4\nl5\nl6\nl7\nl8\nl9\n");
    let t7 = put_tree(
        f.repo.store(),
        &[
            (b"d.rs", EntryKind::File, &b7),
            (b"other.txt", EntryKind::File, &b_other),
        ],
    );
    let r7 = commit(&mut f, &r6, &t7, "c7 edit d.rs", 7_000, 7);

    (f, vec![r1, r2, r3, r4, r5, r6, r7])
}

#[test]
fn log_follow_tracks_three_step_chained_renames_in_lazy_and_eager_modes() {
    let (f, _revs) = build_chained_rename_fixture();
    let paths = vec![vec![b"d.rs".to_vec()]];
    let mut listing = Listing::open(&f.repo, &f.idx, |_| None).unwrap();

    // 1. Lazy streaming mode (default forward text) shows commits plus rename transitions.
    let lazy_out = listing
        .revisions(&follow_query(&paths, None, false, false))
        .unwrap();
    let lazy_lines: Vec<&str> = lazy_out.lines().collect();
    assert_eq!(lazy_lines.len(), 9, "output:\n{lazy_out}");
    assert!(lazy_lines[0].contains("c7 edit d.rs"));
    assert!(lazy_lines[1].contains("c6 exact rename c->d"));
    assert_eq!(lazy_lines[2], "  R c.rs -> d.rs");
    assert!(lazy_lines[3].contains("c5 fuzzy rename b->c"));
    assert_eq!(lazy_lines[4], "  R b.rs -> c.rs");
    assert!(lazy_lines[5].contains("c3 exact rename a->b"));
    assert_eq!(lazy_lines[6], "  R a.rs -> b.rs");
    assert!(lazy_lines[7].contains("c2 edit a.rs"));
    assert!(lazy_lines[8].contains("c1 create a.rs"));
    assert!(!lazy_out.contains("c4 unrelated"));

    // 2. Bounded `-n 3` in lazy mode stops after 3 matching commits (with 2 rename detail lines).
    let mut bounded_q = follow_query(&paths, None, false, false);
    bounded_q.limit = 3;
    let bounded_out = listing.revisions(&bounded_q).unwrap();
    let bounded_lines: Vec<&str> = bounded_out.lines().collect();
    assert_eq!(bounded_lines.len(), 5, "output:\n{bounded_out}");
    assert!(bounded_lines[0].contains("c7 edit d.rs"));
    assert!(bounded_lines[1].contains("c6 exact rename c->d"));
    assert_eq!(bounded_lines[2], "  R c.rs -> d.rs");
    assert!(bounded_lines[3].contains("c5 fuzzy rename b->c"));
    assert_eq!(bounded_lines[4], "  R b.rs -> c.rs");

    // 3. Eager mode via `--reverse` shows commits oldest-first with rename detail lines.
    let rev_out = listing
        .revisions(&follow_query(&paths, Some("all()"), true, false))
        .unwrap();
    let rev_lines: Vec<&str> = rev_out.lines().collect();
    assert_eq!(rev_lines.len(), 9, "output:\n{rev_out}");
    assert!(rev_lines[0].contains("c1 create a.rs"));
    assert!(rev_lines[1].contains("c2 edit a.rs"));
    assert!(rev_lines[2].contains("c3 exact rename a->b"));
    assert_eq!(rev_lines[3], "  R a.rs -> b.rs");
    assert!(rev_lines[4].contains("c5 fuzzy rename b->c"));
    assert_eq!(rev_lines[5], "  R b.rs -> c.rs");
    assert!(rev_lines[6].contains("c6 exact rename c->d"));
    assert_eq!(rev_lines[7], "  R c.rs -> d.rs");
    assert!(rev_lines[8].contains("c7 edit d.rs"));

    // 4. Eager mode via `--json --name-status`.
    let mut json_q = follow_query(&paths, None, false, true);
    json_q.name_status = true;
    let json_out = listing.revisions(&json_q).unwrap();
    let parsed = pqvcs_kernel::json::parse_with_options(
        &json_out,
        pqvcs_kernel::json::ParseOptions {
            max_depth: 16,
            duplicate_keys: pqvcs_kernel::json::DuplicateKeyPolicy::Overwrite,
            surrogates: pqvcs_kernel::json::SurrogatePolicy::Reject,
            leading_zeros: pqvcs_kernel::json::LeadingZeroPolicy::Allow,
            numbers: pqvcs_kernel::json::NumberMode::I64Only,
        },
    )
    .unwrap();
    let revs_json = parsed.as_object().unwrap()["data"].as_object().unwrap()["revisions"]
        .as_array()
        .unwrap();
    assert_eq!(revs_json.len(), 6);
    // Rename commit c6 should report renamed c.rs -> d.rs.
    let c6_files = revs_json[1].as_object().unwrap()["files"]
        .as_array()
        .unwrap();
    let c6_file0 = c6_files[0].as_object().unwrap();
    assert_eq!(c6_file0["status"].as_str(), Some("renamed"));
    assert_eq!(c6_file0["code"].as_str(), Some("R"));
    assert_eq!(c6_file0["path"].as_str(), Some("d.rs"));
    assert_eq!(c6_file0["old_path"].as_str(), Some("c.rs"));

    // 5. High threshold `-M 99` stops at fuzzy rename c5 (cannot cross b.rs -> c.rs).
    // Only c6 (exact rename c.rs -> d.rs) emits a rename detail line.
    let mut strict_q = follow_query(&paths, None, false, false);
    strict_q.find_renames = Some(99);
    let strict_out = listing.revisions(&strict_q).unwrap();
    let strict_lines: Vec<&str> = strict_out.lines().collect();
    assert_eq!(strict_lines.len(), 4, "output:\n{strict_out}");
    assert!(strict_out.contains("c7 edit d.rs"));
    assert!(strict_out.contains("c6 exact rename c->d"));
    assert!(strict_out.contains("  R c.rs -> d.rs"));
    assert!(strict_out.contains("c5 fuzzy rename b->c"));
    assert!(!strict_out.contains("c3 exact rename a->b"));
}

#[test]
fn log_follow_renders_patches_stats_and_name_status_with_active_paths() {
    let (f, _revs) = build_chained_rename_fixture();
    let paths = vec![vec![b"d.rs".to_vec()]];
    let mut listing = Listing::open(&f.repo, &f.idx, |_| None).unwrap();

    let mut patch_q = follow_query(&paths, None, false, false);
    patch_q.patch = true;
    patch_q.name_status = true;
    patch_q.stat = true;
    let out = listing.revisions(&patch_q).unwrap();

    // Rename commits show R old -> new and git-style rename headers.
    assert!(
        out.contains("R c.rs -> d.rs"),
        "missing R c.rs -> d.rs:\n{out}"
    );
    assert!(
        out.contains("R b.rs -> c.rs"),
        "missing R b.rs -> c.rs:\n{out}"
    );
    assert!(
        out.contains("R a.rs -> b.rs"),
        "missing R a.rs -> b.rs:\n{out}"
    );
    assert!(
        out.contains("rename from b.rs"),
        "missing rename from b.rs:\n{out}"
    );
    assert!(
        out.contains("rename to c.rs"),
        "missing rename to c.rs:\n{out}"
    );
    assert!(
        out.contains("+l8"),
        "missing +l8 hunk in fuzzy rename:\n{out}"
    );
    // Pre-rename commits render diffs against a.rs, not d.rs.
    assert!(out.contains("M a.rs"), "missing M a.rs:\n{out}");
    assert!(out.contains("A a.rs"), "missing A a.rs:\n{out}");
    assert!(
        out.contains("+l7"),
        "missing +l7 hunk in pre-rename edit:\n{out}"
    );
}

#[test]
fn log_follow_rejects_zero_paths_multiple_paths_and_ops() {
    let ctx = RunContext::without_directory(Presentation::plain());
    let base = LogArgs {
        count: None,
        ops: false,
        revision: None,
        all: false,
        no_graph: false,
        graph_style: GraphStyleArg::Auto,
        format: LogFormat::Text,
        grep: None,
        pickaxe: None,
        diff_regex: None,
        author: None,
        template: None,
        op_type: None,
        since: None,
        until: None,
        stat: false,
        name_status: false,
        patch: false,
        whitespace: crate::commands::diff::DiffWhitespaceArgs::default(),
        no_patch: false,
        line_ranges: vec![],
        reverse: false,
        follow: true,
        find_renames: None,
        show_signature: false,
        ..LogArgs::default()
    };

    // Zero paths -> InvalidUsage
    let err_zero = log(&base, &ctx).unwrap_err();
    assert!(
        matches!(err_zero, CliError::InvalidUsage(_)),
        "{err_zero:?}"
    );

    // Multiple paths -> InvalidUsage
    let multi = LogArgs {
        paths: vec![PathBuf::from("a.rs"), PathBuf::from("b.rs")],
        ..base
    };
    let err_multi = log(&multi, &ctx).unwrap_err();
    assert!(
        matches!(err_multi, CliError::InvalidUsage(_)),
        "{err_multi:?}"
    );

    // --ops -> InvalidUsage
    let ops = LogArgs {
        ops: true,
        paths: vec![PathBuf::from("a.rs")],
        ..multi
    };
    let err_ops = log(&ops, &ctx).unwrap_err();
    assert!(matches!(err_ops, CliError::InvalidUsage(_)), "{err_ops:?}");
}

fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == 0x1b && bytes.get(i + 1) == Some(&b'[') {
            i += 2;
            while i < bytes.len() && !bytes[i].is_ascii_alphabetic() {
                i += 1;
            }
            if i < bytes.len() {
                i += 1;
            }
        } else {
            let ch = s[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

#[test]
fn log_follow_shows_rename_lines_in_graph_mode_and_omits_them_for_custom_template() {
    use crate::prefs::LogTemplate;

    let (f, _revs) = build_chained_rename_fixture();
    let paths = vec![vec![b"d.rs".to_vec()]];
    let mut listing = Listing::open(&f.repo, &f.idx, |_| None).unwrap();

    // 1. Streaming graph mode (`no_graph = false`).
    let mut stream_graph = follow_query(&paths, None, false, false);
    stream_graph.no_graph = false;
    let sg_out = listing.revisions(&stream_graph).unwrap();
    assert!(sg_out.contains("R c.rs -> d.rs"), "output:\n{sg_out}");
    assert!(sg_out.contains("R b.rs -> c.rs"), "output:\n{sg_out}");
    assert!(sg_out.contains("R a.rs -> b.rs"), "output:\n{sg_out}");

    // 2. Eager graph mode (`--reverse`, `no_graph = false`).
    let mut eager_graph = follow_query(&paths, Some("all()"), true, false);
    eager_graph.no_graph = false;
    let eg_out = listing.revisions(&eager_graph).unwrap();
    assert!(eg_out.contains("R a.rs -> b.rs"), "output:\n{eg_out}");
    assert!(eg_out.contains("R b.rs -> c.rs"), "output:\n{eg_out}");
    assert!(eg_out.contains("R c.rs -> d.rs"), "output:\n{eg_out}");

    // 3. Custom `--template` must NOT inject default rename detail lines (both streaming & eager).
    let tpl = LogTemplate::parse("{description}").unwrap();
    let mut stream_tpl = follow_query(&paths, None, false, false);
    stream_tpl.template = Some(&tpl);
    let st_out = listing.revisions(&stream_tpl).unwrap();
    assert_eq!(st_out.lines().count(), 6, "output:\n{st_out}");
    assert!(!st_out.contains("R c.rs -> d.rs"), "output:\n{st_out}");

    let mut eager_tpl = follow_query(&paths, Some("all()"), true, false);
    eager_tpl.template = Some(&tpl);
    let et_out = listing.revisions(&eager_tpl).unwrap();
    assert_eq!(et_out.lines().count(), 6, "output:\n{et_out}");
    assert!(!et_out.contains("R c.rs -> d.rs"), "output:\n{et_out}");

    // 4. `--name-status` must not emit duplicate rename lines.
    let mut ns_q = follow_query(&paths, None, false, false);
    ns_q.name_status = true;
    let ns_out = listing.revisions(&ns_q).unwrap();
    assert_eq!(
        ns_out.matches("R c.rs -> d.rs").count(),
        1,
        "output:\n{ns_out}"
    );
}

#[test]
fn log_follow_rename_lines_escape_control_bytes_and_preserve_ansi_parity() {
    use crate::display::escape;

    let mut f = fixture();
    let root = init(&mut f);
    let b1 = put_blob(f.repo.store(), b"l1\nl2\nl3\nl4\n");
    let old_name = b"old\x1b[31m\xff.rs".to_vec();
    let new_name = b"new\x07.rs".to_vec();
    let t1 = put_tree(f.repo.store(), &[(&old_name, EntryKind::File, &b1)]);
    let r1 = commit(&mut f, &root, &t1, "create weird", 1_000, 1);

    let t2 = put_tree(f.repo.store(), &[(&new_name, EntryKind::File, &b1)]);
    let _r2 = commit(&mut f, &r1, &t2, "rename weird", 2_000, 2);

    let paths = vec![vec![new_name.clone()]];
    let expected_rename = format!("  R {} -> {}", escape(&old_name), escape(&new_name));

    let mut plain_listing = Listing::open(&f.repo, &f.idx, |_| None).unwrap();
    let colored_pres = Presentation {
        color: true,
        ..Presentation::plain()
    };
    let mut colored_listing =
        Listing::open_with_presentation(&f.repo, &f.idx, |_| None, colored_pres).unwrap();

    // Streaming mode parity.
    let plain_stream = plain_listing
        .revisions(&follow_query(&paths, None, false, false))
        .unwrap();
    let colored_stream = colored_listing
        .revisions(&follow_query(&paths, None, false, false))
        .unwrap();
    assert!(!plain_stream.contains('\x1b'), "output:\n{plain_stream}");
    assert!(
        plain_stream.contains(&expected_rename),
        "missing escaped rename `{expected_rename}`:\n{plain_stream}"
    );
    assert!(colored_stream.contains('\x1b'));
    assert_eq!(strip_ansi(&colored_stream), plain_stream);

    // Eager mode (`--reverse`) parity.
    let plain_eager = plain_listing
        .revisions(&follow_query(&paths, Some("all()"), true, false))
        .unwrap();
    let colored_eager = colored_listing
        .revisions(&follow_query(&paths, Some("all()"), true, false))
        .unwrap();
    assert!(!plain_eager.contains('\x1b'), "output:\n{plain_eager}");
    assert!(
        plain_eager.contains(&expected_rename),
        "missing escaped rename `{expected_rename}`:\n{plain_eager}"
    );
    assert!(colored_eager.contains('\x1b'));
    assert_eq!(strip_ansi(&colored_eager), plain_eager);
}
