use std::fs;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, EntryKind, Tree, TreeEntry, View};
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use crate::commands::RunContext;
use crate::keys::Signer;
use crate::ops::{open_index_write, record, OpIndex};
use crate::repo::{LockMode, Repo};
use crate::term::{strip_ansi, ColorChoice, Presentation, Style, Verbosity};

use super::{
    collect_candidates, filter_candidate_indices, parse_candidate_index, parse_filter_command,
    parse_preview_command, render_candidate_preview, resolve_candidate_prefix, run_picker_loop,
    CandidateRow, FilterCommand, OpPickerMode, PrefixMatch,
};

static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempRepoDir(PathBuf);

impl TempRepoDir {
    fn new(prefix: &str) -> Self {
        let n = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("{prefix}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempRepoDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn row(label: &[u8]) -> CandidateRow {
    let op_id = ObjectId::of_encoded(HashAlgorithm::Sha384, label);
    let op_hex = hex::encode(op_id.digest());
    let rendered = op_hex[..12].to_owned();
    let search_text = op_hex.to_lowercase();
    CandidateRow {
        target_view_id: op_id.clone(),
        rendered,
        search_text,
        op_id,
        op_hex,
    }
}

fn row_with_meta(
    label: &[u8],
    op_type_label: &str,
    signer: &str,
    detail: &str,
    is_undone: bool,
    style: Style,
) -> CandidateRow {
    let op_id = ObjectId::of_encoded(HashAlgorithm::Sha384, label);
    let op_hex = hex::encode(op_id.digest());
    let undone_plain = if is_undone { "  (undone)" } else { "" };
    let undone = if is_undone {
        style.dim(undone_plain)
    } else {
        String::new()
    };
    let rendered = format!(
        "{}  {}  {}{detail}{undone}",
        style.revision_id_unique(&op_hex[..12]),
        style.header(&format!("{op_type_label:<10}")),
        style.signer(signer),
    );
    let search_text =
        format!("{op_hex}  {op_type_label}  {signer}{detail}{undone_plain}").to_lowercase();
    CandidateRow {
        target_view_id: op_id.clone(),
        rendered,
        search_text,
        op_id,
        op_hex,
    }
}

#[test]
fn parse_preview_command_accepts_stat_and_diff_variants() {
    assert_eq!(parse_preview_command("s 1"), Some((false, "1")));
    assert_eq!(parse_preview_command("stat 12"), Some((false, "12")));
    assert_eq!(parse_preview_command("S 3"), Some((false, "3")));
    assert_eq!(parse_preview_command("d 2"), Some((true, "2")));
    assert_eq!(parse_preview_command("diff 4"), Some((true, "4")));
    assert_eq!(parse_preview_command("D 5"), Some((true, "5")));
    assert_eq!(parse_preview_command("s"), None);
    assert_eq!(parse_preview_command("d 1 2"), None);
    assert_eq!(parse_preview_command("x 1"), None);
}

#[test]
fn parse_filter_command_handles_queries_and_bare_slash_reset() {
    assert_eq!(parse_filter_command("/"), Some(FilterCommand::Clear));
    assert_eq!(parse_filter_command("/   "), Some(FilterCommand::Clear));
    assert_eq!(
        parse_filter_command("/save"),
        Some(FilterCommand::Set("save"))
    );
    assert_eq!(
        parse_filter_command("/  branch feat  "),
        Some(FilterCommand::Set("branch feat"))
    );
    assert_eq!(parse_filter_command("save"), None);
    assert_eq!(parse_filter_command("1"), None);
    assert_eq!(parse_filter_command("s 1"), None);
    assert_eq!(parse_filter_command("deadbeef"), None);
    assert_eq!(parse_filter_command(""), None);
}

#[test]
fn parse_candidate_index_handles_bounds_and_leading_zeros() {
    assert_eq!(parse_candidate_index("1", 5), Some(0));
    assert_eq!(parse_candidate_index("5", 5), Some(4));
    assert_eq!(parse_candidate_index("0", 5), None);
    assert_eq!(parse_candidate_index("6", 5), None);
    assert_eq!(parse_candidate_index("01", 5), None);
    assert_eq!(parse_candidate_index("1a", 5), None);
    assert_eq!(parse_candidate_index("", 5), None);
}

#[test]
fn resolve_candidate_prefix_handles_unique_ambiguous_alg_and_unknown() {
    let r1 = row(b"op-1");
    let r2 = row(b"op-2");
    let prefix1 = r1.op_hex[..8].to_owned();
    let full_with_alg = format!("sha384:{}", &r2.op_hex[..10]);
    let wrong_alg = format!("sha256:{}", &r2.op_hex[..10]);

    let rows = vec![r1.clone(), r2.clone()];

    match resolve_candidate_prefix(&rows, &prefix1) {
        PrefixMatch::Unique(id) => assert_eq!(id, r1.op_id),
        _ => panic!("expected unique match for {prefix1}"),
    }
    match resolve_candidate_prefix(&rows, &full_with_alg) {
        PrefixMatch::Unique(id) => assert_eq!(id, r2.op_id),
        _ => panic!("expected unique match for {full_with_alg}"),
    }
    assert!(matches!(
        resolve_candidate_prefix(&rows, &wrong_alg),
        PrefixMatch::None
    ));
    assert!(matches!(
        resolve_candidate_prefix(&rows, "zzzzzz"),
        PrefixMatch::None
    ));

    // Duplicate hex prefix should report Ambiguous.
    let dup = CandidateRow {
        op_id: r2.op_id.clone(),
        op_hex: r1.op_hex.clone(),
        target_view_id: r2.target_view_id.clone(),
        rendered: r2.rendered.clone(),
        search_text: r2.search_text.clone(),
    };
    let ambig_rows = vec![r1, dup];
    assert!(matches!(
        resolve_candidate_prefix(&ambig_rows, &prefix1),
        PrefixMatch::Ambiguous
    ));
}

#[test]
fn filter_candidate_indices_matches_case_insensitively_across_fields() {
    let style = Style::colored();
    let r0 = row_with_meta(
        b"op-save",
        "save",
        "you (Alice) aaaa1111",
        "  Fix Login Bug",
        false,
        style,
    );
    let r1 = row_with_meta(
        b"op-branch",
        "branch",
        "agent 1234abcd Worker",
        "",
        true,
        style,
    );
    let rows = vec![r0.clone(), r1.clone()];

    assert_eq!(filter_candidate_indices(&rows, None), vec![0, 1]);
    assert_eq!(filter_candidate_indices(&rows, Some("ALICE")), vec![0]);
    assert_eq!(filter_candidate_indices(&rows, Some("login bug")), vec![0]);
    assert_eq!(filter_candidate_indices(&rows, Some("BRANCH")), vec![1]);
    assert_eq!(filter_candidate_indices(&rows, Some("worker")), vec![1]);
    assert_eq!(filter_candidate_indices(&rows, Some("UNDONE")), vec![1]);
    assert_eq!(
        filter_candidate_indices(&rows, Some(&r0.op_hex[..10].to_uppercase())),
        vec![0]
    );
    // ANSI escape bytes must not exist in search_text.
    assert!(filter_candidate_indices(&rows, Some("\x1b[")).is_empty());
    assert!(filter_candidate_indices(&rows, Some("no-such-match")).is_empty());
}

#[test]
fn run_picker_loop_filters_renumbers_pages_and_resets_cleanly() {
    let style = Style::plain();
    let r0 = row_with_meta(b"op-0", "save", "you", "  Alpha Task", false, style);
    let r1 = row_with_meta(b"op-1", "branch", "agent", "  Move Main", false, style);
    let r2 = row_with_meta(b"op-2", "save", "you", "  Alpha Followup", true, style);
    let r3 = row_with_meta(b"op-3", "save", "you", "  Beta Task", false, style);
    let rows = vec![r0.clone(), r1.clone(), r2.clone(), r3.clone()];

    let ctx = RunContext::without_directory(Presentation::plain());

    // Filter to "ALPHA" (matches r0 and r2) with page_size=1, page with `m`, then pick `2` -> r2.
    let mut input = io::Cursor::new(b"/ALPHA\nm\n2\n".to_vec());
    let mut out = Vec::new();
    let picked = run_picker_loop(
        &ctx,
        OpPickerMode::Undo,
        false,
        &rows,
        1,
        &mut input,
        &mut out,
    )
    .unwrap();
    assert_eq!(picked, Some(r2.op_id.clone()));
    let text = String::from_utf8(out).unwrap();
    assert!(
        text.contains("filter 'ALPHA': showing 1..1 of 2 matching, 4 total"),
        "{text}"
    );
    assert!(text.contains("/ (clear), m (more), q]:"), "{text}");
    assert!(text.contains("2. "), "{text}");
    assert!(text.contains("Alpha Followup"), "{text}");
}

#[test]
fn run_picker_loop_handles_zero_matches_prefix_selection_reset_and_escaping() {
    let style = Style::plain();
    let r0 = row_with_meta(b"op-a", "save", "you", "  First", false, style);
    let r1 = row_with_meta(b"op-b", "branch", "you", "  Second", false, style);
    let rows = vec![r0.clone(), r1.clone()];
    let ctx = RunContext::without_directory(Presentation::plain());

    // 1. Filter with control/ANSI sequence -> zero matches, escaped query, no `1-0` in prompt,
    //    then bare `/` resets to all rows, then `2` selects r1.
    let mut input = io::Cursor::new(b"/bad\x1b[31mquery\ns 1\n/\n2\n".to_vec());
    let mut out = Vec::new();
    let picked = run_picker_loop(
        &ctx,
        OpPickerMode::Restore,
        false,
        &rows,
        10,
        &mut input,
        &mut out,
    )
    .unwrap();
    assert_eq!(picked, Some(r1.op_id.clone()));
    let text = String::from_utf8(out).unwrap();
    assert!(
        !text.contains('\x1b'),
        "raw ANSI escape must never appear in plain output: {text:?}"
    );
    assert!(
        text.contains("filter 'bad\\x1b[31mquery': 0 of 2 matching"),
        "{text}"
    );
    assert!(
        !text.contains("1-0"),
        "prompt must omit 1-0 when zero rows match: {text}"
    );
    assert!(
        text.contains("Pick operation [<prefix>, /<filter>, / (clear), q]: "),
        "{text}"
    );
    assert!(
        text.contains("no matching operations to preview; enter / to clear filter"),
        "{text}"
    );
    assert!(
        text.contains("Select operation to restore (showing 1..2 of 2):"),
        "{text}"
    );

    // 2. Even with zero matching rows, selecting by unique <prefix> succeeds.
    let prefix = r0.op_hex[..8].to_owned();
    let script = format!("/no-match\n{prefix}\n");
    let mut input = io::Cursor::new(script.into_bytes());
    let mut out = Vec::new();
    let picked = run_picker_loop(
        &ctx,
        OpPickerMode::Undo,
        false,
        &rows,
        10,
        &mut input,
        &mut out,
    )
    .unwrap();
    assert_eq!(picked, Some(r0.op_id.clone()));
}

#[test]
fn run_picker_loop_colored_output_preserves_strip_ansi_parity() {
    let build_rows = |style: Style| {
        vec![
            row_with_meta(b"op-c1", "save", "you", "  Create file", false, style),
            row_with_meta(b"op-c2", "branch", "agent", "  Move ref", true, style),
        ]
    };

    let script = b"?\n/branch\n/nomatch\x1b[31m\n/\nq\n";

    let plain_ctx = RunContext::without_directory(Presentation::plain());
    let mut plain_out = Vec::new();
    let plain_rows = build_rows(Style::plain());
    let res = run_picker_loop(
        &plain_ctx,
        OpPickerMode::Undo,
        false,
        &plain_rows,
        10,
        &mut io::Cursor::new(script.to_vec()),
        &mut plain_out,
    )
    .unwrap();
    assert_eq!(res, None);
    let plain_text = String::from_utf8(plain_out).unwrap();

    let colored_presentation =
        Presentation::resolve(ColorChoice::Always, true, None, false, Verbosity::Normal);
    let colored_ctx = RunContext::without_directory(colored_presentation);
    let mut colored_out = Vec::new();
    let colored_rows = build_rows(Style::colored());
    let res = run_picker_loop(
        &colored_ctx,
        OpPickerMode::Undo,
        false,
        &colored_rows,
        10,
        &mut io::Cursor::new(script.to_vec()),
        &mut colored_out,
    )
    .unwrap();
    assert_eq!(res, None);
    let colored_text = String::from_utf8(colored_out).unwrap();

    assert!(
        colored_text.contains('\x1b'),
        "colored output should contain ANSI SGR sequences"
    );
    assert_eq!(strip_ansi(&colored_text), plain_text);
    assert!(plain_text.contains("/<query>"), "{plain_text}");
    assert!(plain_text.contains("clear active filter"), "{plain_text}");
}

/// Creates a minimal repository containing:
/// - `init` op (empty tree, no branches)
/// - `save` op (adds `hello.txt`, no branches)
/// - `branch` op (same working-copy tree, adds branch `feat` pointing to the save revision)
fn init_repo_with_save_and_branch_op(prefix: &str) -> TempRepoDir {
    let dir = TempRepoDir::new(prefix);
    let repo = Repo::init(dir.path(), HashAlgorithm::Sha384, Profile::Default).unwrap();
    let signer = Signer::Device(KeyPair::generate(Profile::Default).unwrap());
    let mut idx = open_index_write(&repo).unwrap();

    // 1. Init op with empty tree.
    let empty_tree = repo
        .store()
        .put(&Tree::new(vec![]).unwrap().encode().unwrap())
        .unwrap();
    let init_change = Change {
        id: ChangeId([0x11; 16]),
        parents: vec![],
        predecessors: vec![],
        tree: empty_tree,
        description: b"init".to_vec(),
        time: SystemClock.now(),
    };
    let init_rev = repo.store().put(&init_change.encode().unwrap()).unwrap();
    let init_view = View::new(init_rev.clone(), vec![]).unwrap();
    record(
        &repo,
        &mut idx,
        &signer,
        op_type::INIT,
        &init_view,
        std::slice::from_ref(&init_rev),
        None,
    )
    .unwrap();

    // 2. Save op adding `hello.txt`.
    let content = b"hello world\n";
    fs::write(dir.path().join("hello.txt"), content).unwrap();
    let blob_id = repo
        .store()
        .put(
            &Blob {
                content: content.to_vec(),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let save_tree = repo
        .store()
        .put(
            &Tree::new(vec![TreeEntry {
                name: b"hello.txt".to_vec(),
                kind: EntryKind::File,
                target: blob_id,
            }])
            .unwrap()
            .encode()
            .unwrap(),
        )
        .unwrap();
    let save_change = Change {
        id: ChangeId([0x22; 16]),
        parents: vec![init_rev],
        predecessors: vec![],
        tree: save_tree.clone(),
        description: b"Add Hello".to_vec(),
        time: SystemClock.now(),
    };
    let save_rev = repo.store().put(&save_change.encode().unwrap()).unwrap();
    let wc_change = Change {
        id: ChangeId([0x33; 16]),
        parents: vec![save_rev.clone()],
        predecessors: vec![],
        tree: save_tree,
        description: vec![],
        time: SystemClock.now(),
    };
    let wc_rev = repo.store().put(&wc_change.encode().unwrap()).unwrap();
    let save_view = View::new(wc_rev.clone(), vec![]).unwrap();
    record(
        &repo,
        &mut idx,
        &signer,
        op_type::SAVE,
        &save_view,
        &[save_rev.clone(), wc_rev.clone()],
        None,
    )
    .unwrap();

    // 3. Branch-only op adding branch `feat` without changing the working-copy tree.
    let branch_view = View::new(wc_rev, vec![(b"feat".to_vec(), save_rev)]).unwrap();
    record(
        &repo,
        &mut idx,
        &signer,
        op_type::BRANCH,
        &branch_view,
        &[],
        None,
    )
    .unwrap();

    dir
}

#[test]
fn collect_candidates_and_branch_only_preview_render_deltas_and_cache_across_filters() {
    let dir = init_repo_with_save_and_branch_op("pqvcs-op-picker-branch-delta");

    let colored_presentation =
        Presentation::resolve(ColorChoice::Always, true, None, false, Verbosity::Normal);
    let plain_ctx = RunContext::resolve_from(dir.path(), &[], None)
        .unwrap()
        .with_presentation(Presentation::plain());
    let colored_ctx = RunContext::resolve_from(dir.path(), &[], None)
        .unwrap()
        .with_presentation(colored_presentation);

    let (plain_candidates, colored_candidates) = {
        let repo = plain_ctx.open_repo(LockMode::Read).unwrap();
        let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
        (
            collect_candidates(&repo, &idx, &plain_ctx, OpPickerMode::Undo).unwrap(),
            collect_candidates(&repo, &idx, &colored_ctx, OpPickerMode::Undo).unwrap(),
        )
    };

    // Undo candidates are [branch_op (index 0), save_op (index 1)].
    assert_eq!(plain_candidates.len(), 2);
    assert_eq!(colored_candidates.len(), 2);

    // `search_text` must be lowercased and free of ANSI escape sequences even in colored mode.
    for row in &colored_candidates {
        assert!(!row.search_text.contains('\x1b'), "{:?}", row.search_text);
        assert_eq!(row.search_text, row.search_text.to_lowercase());
    }
    assert!(colored_candidates[0].search_text.contains("branch"));
    assert!(colored_candidates[1].search_text.contains("save"));
    assert!(colored_candidates[1].search_text.contains("add hello"));

    // Previewing the branch-only op (index 0) in both stat (`s`) and diff (`d`) modes
    // must show the deleted `feat` branch delta instead of being empty.
    for is_diff in [false, true] {
        let plain_preview = render_candidate_preview(
            &plain_ctx,
            OpPickerMode::Undo,
            false,
            &plain_candidates[0],
            is_diff,
            Style::plain(),
        )
        .unwrap();
        let colored_preview = render_candidate_preview(
            &colored_ctx,
            OpPickerMode::Undo,
            false,
            &colored_candidates[0],
            is_diff,
            Style::colored(),
        )
        .unwrap();
        assert!(
            plain_preview.contains("branches (1):"),
            "is_diff={is_diff}: {plain_preview}"
        );
        assert!(
            plain_preview.contains("deleted feat"),
            "is_diff={is_diff}: {plain_preview}"
        );
        assert!(colored_preview.contains('\x1b'));
        assert_eq!(strip_ansi(&colored_preview), plain_preview);
    }

    // In `run_picker_loop`, previewing candidate 1 (branch op) and then filtering to `/save`
    // so candidate 2 (save op) becomes list item 1 must render the save op's tree diff
    // rather than reusing the branch op's cached preview.
    let mut input = io::Cursor::new(b"s 1\n/save\ns 1\nq\n".to_vec());
    let mut out = Vec::new();
    let res = run_picker_loop(
        &plain_ctx,
        OpPickerMode::Undo,
        false,
        &plain_candidates,
        10,
        &mut input,
        &mut out,
    )
    .unwrap();
    assert_eq!(res, None);
    let loop_text = String::from_utf8(out).unwrap();
    assert!(
        !loop_text.contains("no working-copy path changes"),
        "branch-only preview must not fall back to empty message:\n{loop_text}"
    );
    assert!(loop_text.contains("deleted feat"), "{loop_text}");
    assert!(loop_text.contains("hello.txt"), "{loop_text}");

    // When working-copy files are dirty, previewing the branch-only op still includes
    // branch deltas from `idx.current_view()` AND the dirty working-copy tree diff.
    fs::write(dir.path().join("hello.txt"), b"dirty edit\n").unwrap();
    let dirty_preview = render_candidate_preview(
        &plain_ctx,
        OpPickerMode::Undo,
        false,
        &plain_candidates[0],
        true,
        Style::plain(),
    )
    .unwrap();
    assert!(
        dirty_preview.contains("branches (1):"),
        "dirty wc preview must include branch deltas:\n{dirty_preview}"
    );
    assert!(dirty_preview.contains("deleted feat"), "{dirty_preview}");
    assert!(dirty_preview.contains("-dirty edit"), "{dirty_preview}");
    assert!(dirty_preview.contains("+hello world"), "{dirty_preview}");
}
