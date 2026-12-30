use std::collections::HashMap;
use std::path::PathBuf;

use pqvcs_cli_engine::commands::file_blame::BlobCache;
use pqvcs_cli_engine::commands::file_search::PatternMatcher;
use pqvcs_cli_engine::wc::merge::split_lines;
use pqvcs_cli_runtime::run_context::OutputBuffer;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, EntryKind, Tree, TreeEntry, View};
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel_test_support::CountingStore;

use super::super::{log, GraphStyleArg, LogArgs, LogFormat};
use super::project::LineInterval;
use super::spec::{resolve_func_bounds, LineRangeSelector};
use super::{LineRangeSpec, LineRangeState};
use crate::commands::RunContext;
use crate::error::CliError;
use crate::ops::record;
use crate::ops::test_support::{fixture, init, Fixture};
use crate::term::Presentation;
use crate::wc::portable::NameFolding;
use crate::wc::tree::TreeCache;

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
    parents: &[&ObjectId],
    tree: &ObjectId,
    desc: &str,
    time: u64,
    id_byte: u8,
) -> ObjectId {
    let change = Change {
        id: ChangeId([id_byte; 16]),
        parents: parents.iter().map(|p| (*p).clone()).collect(),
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

fn base_log_args() -> LogArgs {
    LogArgs {
        count: None,
        ops: false,
        revision: None,
        all: false,
        no_graph: true,
        graph_style: GraphStyleArg::Ascii,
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
        no_patch: false,
        line_ranges: vec![],
        whitespace: crate::commands::diff::DiffWhitespaceArgs::default(),
        reverse: false,
        follow: false,
        find_renames: None,
        show_signature: false,
        paths: vec![],
    }
}

fn run_log(repo_root: &std::path::Path, args: &LogArgs, json: bool) -> Result<String, CliError> {
    let stdout = OutputBuffer::new();
    let stderr = OutputBuffer::new();
    let ctx = RunContext::resolve_from(repo_root, &[], None)
        .unwrap()
        .with_presentation(Presentation::plain())
        .with_output_buffers(stdout.clone(), stderr)
        .with_json(json);
    log(args, &ctx)?;
    Ok(String::from_utf8(stdout.take_bytes()).unwrap())
}

fn finish_fixture(f: Fixture) -> (PathBuf, impl Drop) {
    let root = f.repo.root().to_path_buf();
    let dir = f._dir;
    drop(f.repo);
    (root, dir)
}

#[test]
fn resolve_func_bounds_supports_rust_python_and_markdown() {
    let rust_src = b"\
fn first() {
    let x = 1;
}

pub(crate) fn target(a: usize) -> usize {
    if a > 0 {
        return a + 1;
    }
    0
}

fn last() {}
";
    let rust_lines = split_lines(rust_src);
    let m = PatternMatcher::compile("target", false, false).unwrap();
    assert_eq!(
        resolve_func_bounds(&rust_lines, &m),
        Some(LineInterval::new(4, 10))
    );

    let py_src = b"\
def helper():
    return 1

def compute(x):
    if x > 0:
        return x * 2
    return 0

def after():
    pass
";
    let py_lines = split_lines(py_src);
    let m_py = PatternMatcher::compile("compute", false, false).unwrap();
    assert_eq!(
        resolve_func_bounds(&py_lines, &m_py),
        Some(LineInterval::new(3, 7))
    );

    let md_src = b"\
# Title

intro

## Target Section

line a
line b

## Next Section

other
";
    let md_lines = split_lines(md_src);
    let m_md = PatternMatcher::compile("Target Section", false, false).unwrap();
    assert_eq!(
        resolve_func_bounds(&md_lines, &m_md),
        Some(LineInterval::new(4, 8))
    );
}

#[test]
fn rejects_mutual_exclusions_and_invalid_specs() {
    let mut f = fixture();
    let root = init(&mut f);
    let b1 = put_blob(f.repo.store(), b"line1\nline2\nline3\n");
    let t1 = put_tree(f.repo.store(), &[(b"a.rs", EntryKind::File, &b1)]);
    commit(&mut f, &[&root], &t1, "c1", 1_000, 1);
    let (repo_root, _dir) = finish_fixture(f);

    // -L with --ops
    let mut args = base_log_args();
    args.ops = true;
    args.line_ranges = vec!["1,2:a.rs".to_owned()];
    assert!(matches!(
        run_log(&repo_root, &args, false),
        Err(CliError::InvalidUsage(_))
    ));

    // -L with positional PATH
    let mut args = base_log_args();
    args.paths = vec![PathBuf::from("a.rs")];
    args.line_ranges = vec!["1,2:a.rs".to_owned()];
    assert!(matches!(
        run_log(&repo_root, &args, false),
        Err(CliError::InvalidUsage(_))
    ));

    // -L with --follow
    let mut args = base_log_args();
    args.follow = true;
    args.line_ranges = vec!["1,2:a.rs".to_owned()];
    assert!(matches!(
        run_log(&repo_root, &args, false),
        Err(CliError::InvalidUsage(_))
    ));

    // Invalid syntax, zero-based, inverted, +0, out-of-bounds, missing file, missing func
    for bad in [
        "1:a.rs",
        "0,2:a.rs",
        "3,1:a.rs",
        "1,+0:a.rs",
        "1,10:a.rs",
        "1,2:missing.rs",
        ":nonexistent_fn:a.rs",
        "::a.rs",
        "1,2:",
    ] {
        let mut args = base_log_args();
        args.line_ranges = vec![bad.to_owned()];
        let err = run_log(&repo_root, &args, false).unwrap_err();
        assert!(
            matches!(err, CliError::InvalidUsage(_)),
            "expected InvalidUsage for '{bad}', got {err:?}"
        );
    }
}

#[test]
fn traces_numeric_ranges_with_start_end_and_count_and_no_patch() {
    let mut f = fixture();
    let root = init(&mut f);

    // c1: create file with 8 lines
    let b1 = put_blob(f.repo.store(), b"l1\nl2\nl3\nl4\nl5\nl6\nl7\nl8\n");
    let t1 = put_tree(f.repo.store(), &[(b"a.txt", EntryKind::File, &b1)]);
    let r1 = commit(&mut f, &[&root], &t1, "c1 create", 1_000, 1);

    // c2: edit line 1 only (before tracked range) -> should shift range, not match
    let b2 = put_blob(
        f.repo.store(),
        b"l1-edit\nl1b\nl2\nl3\nl4\nl5\nl6\nl7\nl8\n",
    );
    let t2 = put_tree(f.repo.store(), &[(b"a.txt", EntryKind::File, &b2)]);
    let r2 = commit(&mut f, &[&r1], &t2, "c2 header insert", 2_000, 2);

    // c3: edit line 6 (which was l5) -> matches!
    let b3 = put_blob(
        f.repo.store(),
        b"l1-edit\nl1b\nl2\nl3\nl4\nl5-v2\nl6\nl7\nl8\n",
    );
    let t3 = put_tree(f.repo.store(), &[(b"a.txt", EntryKind::File, &b3)]);
    let r3 = commit(&mut f, &[&r2], &t3, "c3 edit l5", 3_000, 3);

    // c4: edit unrelated line 9 (l8) -> should not match
    let b4 = put_blob(
        f.repo.store(),
        b"l1-edit\nl1b\nl2\nl3\nl4\nl5-v2\nl6\nl7\nl8-edit\n",
    );
    let t4 = put_tree(f.repo.store(), &[(b"a.txt", EntryKind::File, &b4)]);
    let _r4 = commit(&mut f, &[&r3], &t4, "c4 edit l8", 4_000, 4);
    let (repo_root, _dir) = finish_fixture(f);

    // Track lines 5,7 (l4, l5-v2, l6) using START,END and START,+COUNT
    let mut args = base_log_args();
    args.line_ranges = vec!["5,7:a.txt".to_owned()];
    let out = run_log(&repo_root, &args, false).unwrap();
    assert!(out.contains("c3 edit l5"), "{out}");
    assert!(out.contains("c1 create"), "{out}");
    assert!(!out.contains("c2 header insert"), "{out}");
    assert!(!out.contains("c4 edit l8"), "{out}");
    assert!(out.contains("-l5"), "{out}");
    assert!(out.contains("+l5-v2"), "{out}");
    assert!(!out.contains("l8-edit"), "{out}");

    // Same with START,+3
    let mut count_args = base_log_args();
    count_args.line_ranges = vec!["5,+3:a.txt".to_owned()];
    let count_out = run_log(&repo_root, &count_args, false).unwrap();
    assert_eq!(out, count_out);

    // With --no-patch (-s), hunks are suppressed
    let mut no_patch_args = base_log_args();
    no_patch_args.line_ranges = vec!["5,7:a.txt".to_owned()];
    no_patch_args.no_patch = true;
    let np_out = run_log(&repo_root, &no_patch_args, false).unwrap();
    assert!(np_out.contains("c3 edit l5"), "{np_out}");
    assert!(np_out.contains("c1 create"), "{np_out}");
    assert!(!np_out.contains("@@ "), "{np_out}");
}

#[test]
fn traces_function_across_edits_and_renames_and_stops_at_creation() {
    let mut f = fixture();
    let root = init(&mut f);

    // c1: file exists BEFORE target function is created
    let b1 = put_blob(f.repo.store(), b"fn alpha() {\n    1\n}\n");
    let t1 = put_tree(f.repo.store(), &[(b"old.rs", EntryKind::File, &b1)]);
    let r1 = commit(&mut f, &[&root], &t1, "c1 before beta", 1_000, 1);

    // c2: introduces fn beta()
    let b2 = put_blob(
        f.repo.store(),
        b"fn alpha() {\n    1\n}\n\nfn beta() {\n    let v = 10;\n    v\n}\n",
    );
    let t2 = put_tree(f.repo.store(), &[(b"old.rs", EntryKind::File, &b2)]);
    let r2 = commit(&mut f, &[&r1], &t2, "c2 add beta", 2_000, 2);

    // c3: exact rename old.rs -> new.rs (no content change)
    let t3 = put_tree(f.repo.store(), &[(b"new.rs", EntryKind::File, &b2)]);
    let r3 = commit(&mut f, &[&r2], &t3, "c3 rename to new.rs", 3_000, 3);

    // c4: edit fn alpha() only (unrelated to beta)
    let b4 = put_blob(
        f.repo.store(),
        b"fn alpha() {\n    let a = 1;\n    a + 1\n}\n\nfn beta() {\n    let v = 10;\n    v\n}\n",
    );
    let t4 = put_tree(f.repo.store(), &[(b"new.rs", EntryKind::File, &b4)]);
    let r4 = commit(&mut f, &[&r3], &t4, "c4 edit alpha", 4_000, 4);

    // c5: edit fn beta()
    let b5 = put_blob(
        f.repo.store(),
        b"fn alpha() {\n    let a = 1;\n    a + 1\n}\n\nfn beta() {\n    let v = 20;\n    v + 1\n}\n",
    );
    let t5 = put_tree(f.repo.store(), &[(b"new.rs", EntryKind::File, &b5)]);
    let _r5 = commit(&mut f, &[&r4], &t5, "c5 edit beta", 5_000, 5);
    let (repo_root, _dir) = finish_fixture(f);

    let mut args = base_log_args();
    args.line_ranges = vec![":beta:new.rs".to_owned()];
    let out = run_log(&repo_root, &args, false).unwrap();
    assert!(out.contains("c5 edit beta"), "{out}");
    assert!(out.contains("c2 add beta"), "{out}");
    assert!(
        !out.contains("c1 before beta"),
        "must stop at creation commit: {out}"
    );
    assert!(!out.contains("c3 rename to new.rs"), "{out}");
    assert!(!out.contains("c4 edit alpha"), "{out}");
    assert!(out.contains("+    let v = 20;"), "{out}");
    assert!(out.contains("+fn beta() {"), "{out}");

    // Verify --reverse produces oldest-first order (c2 before c5)
    let mut rev_args = base_log_args();
    rev_args.line_ranges = vec![":beta:new.rs".to_owned()];
    rev_args.reverse = true;
    let rev_out = run_log(&repo_root, &rev_args, false).unwrap();
    let pos_c2 = rev_out.find("c2 add beta").expect("c2 in reverse output");
    let pos_c5 = rev_out.find("c5 edit beta").expect("c5 in reverse output");
    assert!(pos_c2 < pos_c5, "expected oldest first:\n{rev_out}");

    // Verify -n 1 limits to newest matching commit
    let mut lim_args = base_log_args();
    lim_args.line_ranges = vec![":beta:new.rs".to_owned()];
    lim_args.count = Some(1);
    let lim_out = run_log(&repo_root, &lim_args, false).unwrap();
    assert!(lim_out.contains("c5 edit beta"), "{lim_out}");
    assert!(!lim_out.contains("c2 add beta"), "{lim_out}");
}

#[test]
fn multiple_line_ranges_merge_overlapping_hunks_without_duplicates() {
    let mut f = fixture();
    let root = init(&mut f);

    let b1 = put_blob(f.repo.store(), b"l1\nl2\nl3\nl4\nl5\nl6\nl7\nl8\n");
    let t1 = put_tree(f.repo.store(), &[(b"f.txt", EntryKind::File, &b1)]);
    let r1 = commit(&mut f, &[&root], &t1, "c1 init", 1_000, 1);

    let b2 = put_blob(f.repo.store(), b"l1\nl2-mod\nl3\nl4-mod\nl5\nl6\nl7\nl8\n");
    let t2 = put_tree(f.repo.store(), &[(b"f.txt", EntryKind::File, &b2)]);
    let _r2 = commit(&mut f, &[&r1], &t2, "c2 edit both", 2_000, 2);
    let (repo_root, _dir) = finish_fixture(f);

    let mut args = base_log_args();
    args.line_ranges = vec!["1,3:f.txt".to_owned(), "2,5:f.txt".to_owned()];
    let out = run_log(&repo_root, &args, false).unwrap();
    // Overlapping ranges must merge into a single hunk without duplicating `+l2-mod`
    assert_eq!(out.matches("+l2-mod").count(), 1, "{out}");
    assert_eq!(out.matches("+l4-mod").count(), 1, "{out}");
}

#[test]
fn merge_commit_skips_passthrough_and_keeps_combined_edit() {
    let mut f = fixture();
    let root = init(&mut f);

    // Base
    let b0 = put_blob(f.repo.store(), b"a\nb\nc\nd\n");
    let t0 = put_tree(f.repo.store(), &[(b"m.txt", EntryKind::File, &b0)]);
    let r0 = commit(&mut f, &[&root], &t0, "c0 base", 1_000, 1);

    // Branch A modifies line 2
    let ba = put_blob(f.repo.store(), b"a\nb-branchA\nc\nd\n");
    let ta = put_tree(f.repo.store(), &[(b"m.txt", EntryKind::File, &ba)]);
    let ra = commit(&mut f, &[&r0], &ta, "cA edit line 2", 2_000, 2);

    // Branch B modifies unrelated line 4
    let bb = put_blob(f.repo.store(), b"a\nb\nc\nd-branchB\n");
    let tb = put_tree(f.repo.store(), &[(b"m.txt", EntryKind::File, &bb)]);
    let rb = commit(&mut f, &[&r0], &tb, "cB edit line 4", 2_500, 3);

    // Clean pass-through merge (line 2 identical to Branch A)
    let bm1 = put_blob(f.repo.store(), b"a\nb-branchA\nc\nd-branchB\n");
    let tm1 = put_tree(f.repo.store(), &[(b"m.txt", EntryKind::File, &bm1)]);
    let rm1 = commit(&mut f, &[&ra, &rb], &tm1, "cM1 clean merge", 3_000, 4);

    // Conflict-resolving merge that introduces a new combined edit on line 2
    let bm2 = put_blob(f.repo.store(), b"a\nb-combined\nc\nd-branchB\n");
    let tm2 = put_tree(f.repo.store(), &[(b"m.txt", EntryKind::File, &bm2)]);
    let _rm2 = commit(&mut f, &[&rm1, &rb], &tm2, "cM2 combined merge", 4_000, 5);
    let (repo_root, _dir) = finish_fixture(f);

    // Inspect at rm1 (-r): clean pass-through merge is skipped
    let mut args1 = base_log_args();
    args1.revision = Some(rm1.render());
    args1.line_ranges = vec!["2,2:m.txt".to_owned()];
    let out1 = run_log(&repo_root, &args1, false).unwrap();
    assert!(
        !out1.contains("cM1 clean merge"),
        "clean pass-through merge should be skipped: {out1}"
    );
    assert!(out1.contains("cA edit line 2"), "{out1}");
    assert!(out1.contains("c0 base"), "{out1}");
    assert!(!out1.contains("cB edit line 4"), "{out1}");

    // Inspect at @ (rm2): combined merge is kept
    let mut args2 = base_log_args();
    args2.line_ranges = vec!["2,2:m.txt".to_owned()];
    let out2 = run_log(&repo_root, &args2, false).unwrap();
    assert!(
        out2.contains("cM2 combined merge"),
        "merge with combined edit must be kept: {out2}"
    );
    assert!(out2.contains("+b-combined"), "{out2}");
    assert!(out2.contains("cA edit line 2"), "{out2}");
}

#[test]
fn json_output_preserves_schema_and_emits_structured_hunks_and_signatures() {
    let mut f = fixture();
    let root = init(&mut f);

    let b1 = put_blob(f.repo.store(), b"line1\nline2\nline3\nline4\n");
    let t1 = put_tree(f.repo.store(), &[(b"auth.rs", EntryKind::File, &b1)]);
    let r1 = commit(&mut f, &[&root], &t1, "c1 init auth", 1_000, 1);

    let b2 = put_blob(f.repo.store(), b"line1\nline2-secure\nline3\nline4\n");
    let t2 = put_tree(f.repo.store(), &[(b"auth.rs", EntryKind::File, &b2)]);
    let _r2 = commit(&mut f, &[&r1], &t2, "c2 harden auth", 2_000, 2);
    let (repo_root, _dir) = finish_fixture(f);

    // 1. Without -L: JSON must NOT contain "line_ranges"
    let plain_args = base_log_args();
    let plain_json = run_log(&repo_root, &plain_args, true).unwrap();
    assert!(
        plain_json.contains(r#""schema":"pqvcs/log/v1""#),
        "{plain_json}"
    );
    assert!(!plain_json.contains(r#""line_ranges""#), "{plain_json}");

    // 2. With -L and --show-signature: JSON contains pqvcs/log/v1, signature, line_ranges, and hunks
    let mut lr_args = base_log_args();
    lr_args.line_ranges = vec!["2,3:auth.rs".to_owned()];
    lr_args.show_signature = true;
    let lr_json = run_log(&repo_root, &lr_args, true).unwrap();
    assert!(lr_json.contains(r#""schema":"pqvcs/log/v1""#), "{lr_json}");
    assert!(lr_json.contains(r#""line_ranges":["#), "{lr_json}");
    assert!(lr_json.contains(r#""path":"auth.rs""#), "{lr_json}");
    assert!(lr_json.contains(r#""start_line":2"#), "{lr_json}");
    assert!(lr_json.contains(r#""end_line":3"#), "{lr_json}");
    assert!(lr_json.contains(r#""hunks":["#), "{lr_json}");
    assert!(
        lr_json.contains(r#""kind":"delete","content":"line2""#),
        "{lr_json}"
    );
    assert!(
        lr_json.contains(r#""kind":"add","content":"line2-secure""#),
        "{lr_json}"
    );
    assert!(
        lr_json.contains(r#""signature":{"status":"verified""#),
        "{lr_json}"
    );

    // 3. Text output with --show-signature displays signature status
    let lr_text = run_log(&repo_root, &lr_args, false).unwrap();
    assert!(lr_text.contains("c2 harden auth"), "{lr_text}");
    assert!(lr_text.contains("[verified]"), "{lr_text}");
    assert!(lr_text.contains("+line2-secure"), "{lr_text}");
}

#[test]
fn fuzzy_rename_and_filters_work_in_lazy_and_eager_modes() {
    let mut f = fixture();
    let root = init(&mut f);

    let b1 = put_blob(
        f.repo.store(),
        b"line1\nline2\nline3\nline4\nline5\nline6\nline7\nline8\n",
    );
    let t1 = put_tree(f.repo.store(), &[(b"src_old.rs", EntryKind::File, &b1)]);
    let r1 = commit(&mut f, &[&root], &t1, "c1 create old", 1_700_000_000_000, 1);

    // Fuzzy rename src_old.rs -> src_new.rs while editing line 4
    let b2 = put_blob(
        f.repo.store(),
        b"line1\nline2\nline3\nline4-renamed-edit\nline5\nline6\nline7\nline8\n",
    );
    let t2 = put_tree(f.repo.store(), &[(b"src_new.rs", EntryKind::File, &b2)]);
    let _r2 = commit(&mut f, &[&r1], &t2, "c2 fuzzy rename", 1_700_086_400_000, 2);
    let (repo_root, _dir) = finish_fixture(f);

    let mut args = base_log_args();
    args.line_ranges = vec!["3,5:src_new.rs".to_owned()];
    args.find_renames = Some(50);

    // Text output shows rename metadata and scoped hunk
    let text = run_log(&repo_root, &args, false).unwrap();
    assert!(text.contains("c2 fuzzy rename"), "{text}");
    assert!(text.contains("c1 create old"), "{text}");
    assert!(text.contains("rename from src_old.rs"), "{text}");
    assert!(text.contains("rename to src_new.rs"), "{text}");
    assert!(text.contains("+line4-renamed-edit"), "{text}");

    // JSON output includes old_path and similarity
    let json = run_log(&repo_root, &args, true).unwrap();
    assert!(json.contains(r#""path":"src_new.rs""#), "{json}");
    assert!(json.contains(r#""old_path":"src_old.rs""#), "{json}");
    assert!(json.contains(r#""similarity":"#), "{json}");

    // --since filters out c1 while keeping c2 (both forward lazy and --reverse eager)
    let mut since_args = base_log_args();
    since_args.line_ranges = vec!["3,5:src_new.rs".to_owned()];
    since_args.since = Some("2023-11-15T00:00:00Z".to_owned());
    let since_text = run_log(&repo_root, &since_args, false).unwrap();
    assert!(since_text.contains("c2 fuzzy rename"), "{since_text}");
    assert!(!since_text.contains("c1 create old"), "{since_text}");

    since_args.reverse = true;
    let since_rev_text = run_log(&repo_root, &since_args, false).unwrap();
    assert!(
        since_rev_text.contains("c2 fuzzy rename"),
        "{since_rev_text}"
    );
    assert!(
        !since_rev_text.contains("c1 create old"),
        "{since_rev_text}"
    );
}

fn put_change(
    store: &dyn ObjectStore,
    changes: &mut HashMap<ObjectId, Change>,
    parents: &[&ObjectId],
    tree: &ObjectId,
    seq: u64,
) -> ObjectId {
    let mut raw_id = [0u8; 16];
    for (dst, src) in raw_id.iter_mut().zip(seq.to_le_bytes().iter()) {
        *dst = *src;
    }
    let change = Change {
        id: ChangeId(raw_id),
        parents: parents.iter().map(|p| (*p).clone()).collect(),
        predecessors: Vec::new(),
        tree: tree.clone(),
        description: format!("c{seq}").into_bytes(),
        time: seq.saturating_mul(1_000),
    };
    let rev = store.put(&change.encode().unwrap()).unwrap();
    changes.insert(rev.clone(), change);
    rev
}

fn make_lines_spec(path: &str, start: usize, end: usize) -> LineRangeSpec {
    LineRangeSpec {
        raw: format!("{start},{end}:{path}"),
        segments: path.split('/').map(|s| s.as_bytes().to_vec()).collect(),
        path_display: path.to_owned(),
        selector: LineRangeSelector::Lines { start, end },
    }
}

fn put_files(store: &dyn ObjectStore, files: &[(&[u8], &ObjectId)]) -> ObjectId {
    let entries: Vec<(&[u8], EntryKind, &ObjectId)> = files
        .iter()
        .map(|(name, id)| (*name, EntryKind::File, *id))
        .collect();
    put_tree(store, &entries)
}

fn new_state(spec: &LineRangeSpec, budget: Option<usize>) -> LineRangeState<'_> {
    let mut s = LineRangeState::new(std::slice::from_ref(spec), 50, NameFolding::default());
    if let Some(b) = budget {
        s.blob_cache = BlobCache::new(b);
    }
    s
}

fn eval_rev(
    state: &mut LineRangeState<'_>,
    store: &dyn ObjectStore,
    rev: &ObjectId,
    changes: &mut HashMap<ObjectId, Change>,
    tc: &mut TreeCache<'_>,
) -> bool {
    state.evaluate_revision(store, rev, changes, tc).unwrap()
}

#[test]
fn untouched_commits_short_circuit_without_extra_blob_loads() {
    let store = CountingStore::memory(HashAlgorithm::Sha384);
    let tracked_content: Vec<u8> = (1usize..=1_000)
        .flat_map(|i| format!("line {i:04}: tracked payload content\n").into_bytes())
        .collect();
    let tracked_blob = put_blob(&store, &tracked_content);

    let mut changes = HashMap::new();
    let mut revs = Vec::with_capacity(51);
    let mut prev: Option<ObjectId> = None;
    for idx in 0u64..=50 {
        let noise = put_blob(&store, format!("unrelated {idx}\n").as_bytes());
        let tree = put_files(
            &store,
            &[(b"tracked.txt", &tracked_blob), (b"noise.txt", &noise)],
        );
        let parents: Vec<&ObjectId> = prev.iter().collect();
        let rev = put_change(&store, &mut changes, &parents, &tree, idx);
        revs.push(rev.clone());
        prev = Some(rev);
    }

    let spec = make_lines_spec("tracked.txt", 500, 505);

    // Budget 0: any read_blob hits CountingStore; untouched commits must not call read_blob.
    let mut state = new_state(&spec, Some(0));
    let mut tc = TreeCache::new(&store);
    store.reset();
    let mut matched = Vec::new();
    for (step, rev) in revs.iter().rev().enumerate() {
        let is_match = eval_rev(&mut state, &store, rev, &mut changes, &mut tc);
        if is_match {
            matched.push(rev.clone());
        }
        if step < 50 {
            assert!(!is_match);
            assert_eq!(store.get_count_for(&tracked_blob), 1);
        }
    }
    assert_eq!(matched, vec![revs.first().unwrap().clone()]);
    assert_eq!(store.get_count_for(&tracked_blob), 2);

    // Default BlobCache budget: tracked_blob is loaded once for the entire walk.
    let mut cached = new_state(&spec, None);
    let mut tc = TreeCache::new(&store);
    store.reset();
    let count = revs
        .iter()
        .rev()
        .filter(|rev| eval_rev(&mut cached, &store, rev, &mut changes, &mut tc))
        .count();
    assert_eq!(count, 1);
    assert_eq!(store.get_count_for(&tracked_blob), 1);
}

#[test]
fn exact_rename_short_circuits_without_extra_blob_loads() {
    let store = CountingStore::memory(HashAlgorithm::Sha384);
    let b1 = put_blob(&store, b"l1\nl2\nl3\nl4\n");
    let b2 = put_blob(&store, b"l1\nl2-edited\nl3\nl4\n");
    let noise = put_blob(&store, b"noise\n");

    let mut changes = HashMap::new();
    let t1 = put_files(&store, &[(b"old.txt", &b1)]);
    let r1 = put_change(&store, &mut changes, &[], &t1, 1);
    let t2 = put_files(&store, &[(b"old.txt", &b2)]);
    let r2 = put_change(&store, &mut changes, &[&r1], &t2, 2);
    let t3 = put_files(&store, &[(b"new.txt", &b2)]);
    let r3 = put_change(&store, &mut changes, &[&r2], &t3, 3);
    let t4 = put_files(&store, &[(b"new.txt", &b2), (b"noise.txt", &noise)]);
    let r4 = put_change(&store, &mut changes, &[&r3], &t4, 4);

    let spec = make_lines_spec("new.txt", 2, 2);
    let mut state = new_state(&spec, Some(0));
    let mut tc = TreeCache::new(&store);
    store.reset();

    assert!(!eval_rev(&mut state, &store, &r4, &mut changes, &mut tc));
    assert_eq!(store.get_count_for(&b2), 1);
    // Exact 100% rename must not re-read b2 and must propagate intervals to old.txt.
    assert!(!eval_rev(&mut state, &store, &r3, &mut changes, &mut tc));
    assert_eq!(store.get_count_for(&b2), 1);
    assert!(eval_rev(&mut state, &store, &r2, &mut changes, &mut tc));
    assert_eq!(
        state.info(&r2).unwrap().files.first().unwrap().path,
        b"old.txt"
    );
    assert!(eval_rev(&mut state, &store, &r1, &mut changes, &mut tc));
}

#[test]
fn merge_with_one_unchanged_parent_short_circuits_and_skips_merge() {
    let store = CountingStore::memory(HashAlgorithm::Sha384);
    let b0 = put_blob(&store, b"a\nb\nc\nd\n");
    let ba = put_blob(&store, b"a\nb-branchA\nc\nd\n");
    let other_b = put_blob(&store, b"other branch change\n");

    let mut changes = HashMap::new();
    let t0 = put_files(&store, &[(b"m.txt", &b0)]);
    let r0 = put_change(&store, &mut changes, &[], &t0, 1);
    let ta = put_files(&store, &[(b"m.txt", &ba)]);
    let ra = put_change(&store, &mut changes, &[&r0], &ta, 2);
    let tb = put_files(&store, &[(b"m.txt", &b0), (b"other.txt", &other_b)]);
    let rb = put_change(&store, &mut changes, &[&r0], &tb, 3);
    let tm = put_files(&store, &[(b"m.txt", &ba), (b"other.txt", &other_b)]);
    let rm = put_change(&store, &mut changes, &[&ra, &rb], &tm, 4);

    let spec = make_lines_spec("m.txt", 2, 2);
    let mut state = new_state(&spec, Some(0));
    let mut tc = TreeCache::new(&store);
    store.reset();

    // Init loads `ba` once; parent 0 (`ra`) short-circuits with 0 reads; parent 1 (`rb`) diffs.
    assert!(!eval_rev(&mut state, &store, &rm, &mut changes, &mut tc));
    assert_eq!(store.get_count_for(&ba), 2);
    assert_eq!(store.get_count_for(&b0), 1);
    assert!(eval_rev(&mut state, &store, &ra, &mut changes, &mut tc));
    assert!(!eval_rev(&mut state, &store, &rb, &mut changes, &mut tc));
    assert!(eval_rev(&mut state, &store, &r0, &mut changes, &mut tc));
}

#[test]
fn history_exceeding_blob_cache_budget_evicts_and_handles_oversized_blobs() {
    let store = CountingStore::memory(HashAlgorithm::Sha384);
    let mut changes = HashMap::new();
    let mut revs = Vec::with_capacity(6);
    let mut prev: Option<ObjectId> = None;

    for idx in 0u64..6 {
        let buf: Vec<u8> = (1usize..=50)
            .flat_map(|n| {
                let s = if n == 25 {
                    format!("line 25: revision {idx} payload padding 0123456789\n")
                } else {
                    format!("line {n:02}: stable content padding 0123456789abcdef\n")
                };
                s.into_bytes()
            })
            .collect();
        let blob = put_blob(&store, &buf);
        let tree = put_tree(&store, &[(b"large.txt", EntryKind::File, &blob)]);
        let parents: Vec<&ObjectId> = prev.iter().collect();
        let rev = put_change(&store, &mut changes, &parents, &tree, idx);
        revs.push(rev.clone());
        prev = Some(rev);
    }

    let spec = make_lines_spec("large.txt", 25, 25);
    // 4 KiB triggers LRU eviction across ~12 KiB of blobs; 64 B exercises Weak oversized handles.
    for budget in [4 * 1024usize, 64usize] {
        let mut state = new_state(&spec, Some(budget));
        let mut tc = TreeCache::new(&store);
        let mut matched = 0usize;
        for rev in revs.iter().rev() {
            if eval_rev(&mut state, &store, rev, &mut changes, &mut tc) {
                matched = matched.saturating_add(1);
                let file = state.info(rev).unwrap().files.first().unwrap();
                let coord = file.ranges.first().unwrap();
                assert_eq!((coord.start_line, coord.end_line), (25, 25));
            }
        }
        assert_eq!(matched, 6, "all 6 edits should match with budget={budget}");
    }
}
