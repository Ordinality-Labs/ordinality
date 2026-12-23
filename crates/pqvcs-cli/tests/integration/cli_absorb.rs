//! CLI integration tests for `ord absorb`.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use pqvcs_cli::keys::device_signer;
use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli::wc::tree::{flatten, EmptyDirs};
use pqvcs_kernel::chunk::{read_file, store_file, ChunkerParams};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, EntryKind, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_keystore::KeyStore;

use crate::cli_git_colocate::{git_ok, ok, ord_command};
use crate::common::fixture::Hist;
use crate::common::{
    current_view, inspect_read_only, load_change as load_change_from_repo, read_work, text,
    write_work, OrdHarness,
};
use crate::git_common::init_git;

fn init_repo(ord: &OrdHarness) {
    let mut hist = Hist::for_ord(ord);
    hist.init_wc();
    hist.close();
}

fn save_repo(ord: &OrdHarness, message: &str) {
    let mut hist = Hist::open_ord(ord);
    hist.save_worktree(message);
    hist.close();
}

fn load_view(ord: &OrdHarness) -> View {
    inspect_read_only(ord, current_view)
}

fn load_change(ord: &OrdHarness, id: &ObjectId) -> Change {
    inspect_read_only(ord, |repo, _| load_change_from_repo(repo, id))
}

fn read_file_at(ord: &OrdHarness, rev: &ObjectId, path: &str) -> Option<Vec<u8>> {
    inspect_read_only(ord, |repo, _| {
        let change = load_change_from_repo(repo, rev);
        let tree = Tree::decode(&repo.store().get(&change.tree).unwrap()).unwrap();
        let mut flat = BTreeMap::new();
        flatten(repo.store(), &tree, &mut flat, None, EmptyDirs::Omit).unwrap();
        let entry = flat.get(path.as_bytes())?;
        if !matches!(entry.kind, EntryKind::File | EntryKind::Executable) {
            return None;
        }
        Some(read_file(repo.store(), &entry.target).unwrap())
    })
}

fn entry_kind_at(ord: &OrdHarness, rev: &ObjectId, path: &str) -> Option<EntryKind> {
    inspect_read_only(ord, |repo, _| {
        let change = load_change_from_repo(repo, rev);
        let tree = Tree::decode(&repo.store().get(&change.tree).unwrap()).unwrap();
        let mut flat = BTreeMap::new();
        flatten(repo.store(), &tree, &mut flat, None, EmptyDirs::Omit).unwrap();
        flat.get(path.as_bytes()).map(|e| e.kind)
    })
}

fn snapshot_dir_tree(root: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.is_file() {
                let rel = path
                    .strip_prefix(root)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                out.insert(rel, fs::read(&path).unwrap());
            }
        }
    }
    out
}

fn create_commit(
    ord: &OrdHarness,
    parents: Vec<ObjectId>,
    files: &[(&[u8], EntryKind, &[u8])],
    description: &str,
) -> ObjectId {
    let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
    let mut flat = BTreeMap::new();
    for &(path, kind, content) in files {
        let target = store_file(
            repo.store(),
            repo.config().hash,
            content,
            &ChunkerParams::default(),
        )
        .unwrap();
        flat.insert(path.to_vec(), pqvcs_cli::wc::state::Entry { kind, target });
    }
    let tree = pqvcs_cli::wc::tree::build_tree(repo.store(), &flat).unwrap();
    let change = Change {
        id: ChangeId::random().unwrap(),
        parents,
        predecessors: Vec::new(),
        tree,
        description: description.as_bytes().to_vec(),
        time: SystemClock.now(),
    };
    repo.store().put(&change.encode().unwrap()).unwrap()
}

fn add_branch(ord: &OrdHarness, branch_name: &[u8], tip: ObjectId) {
    let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let keys = KeyStore::file(ord.key_dir());
    let signer = device_signer(&repo, &keys, &mut Vec::new()).unwrap();
    let view = View::decode(&repo.store().get(idx.current_view().unwrap()).unwrap()).unwrap();
    let mut branches = view.branches().to_vec();
    branches.retain(|(n, _)| n.as_slice() != branch_name);
    branches.push((branch_name.to_vec(), tip.clone()));
    let next_view =
        View::new_with_tags(view.working_copy.clone(), branches, view.tags().to_vec()).unwrap();
    record(
        &repo,
        &mut idx,
        &signer,
        op_type::REBASE,
        &next_view,
        &[tip],
        None,
    )
    .unwrap();
}

#[test]
fn absorb_routes_edits_across_multi_change_stack_and_verifies() {
    let ord = OrdHarness::new("absorb_multi_stack");
    init_repo(&ord);

    write_work(&ord, "a.txt", b"a1\na2\na3\n");
    save_repo(&ord, "add a");
    let c1 = load_change(&ord, &load_view(&ord).working_copy).parents[0].clone();
    let c1_change_id = load_change(&ord, &c1).id;

    write_work(&ord, "b.txt", b"b1\nb2\nb3\n");
    save_repo(&ord, "add b");
    let c2 = load_change(&ord, &load_view(&ord).working_copy).parents[0].clone();
    let c2_change_id = load_change(&ord, &c2).id;

    write_work(&ord, "c.txt", b"c1\nc2\nc3\n");
    save_repo(&ord, "add c");
    let c3 = load_change(&ord, &load_view(&ord).working_copy).parents[0].clone();
    let c3_change_id = load_change(&ord, &c3).id;

    // Edit one line in each of the three files in the working copy.
    write_work(&ord, "a.txt", b"a1\na2_fixed\na3\n");
    write_work(&ord, "b.txt", b"b1_fixed\nb2\nb3\n");
    write_work(&ord, "c.txt", b"c1\nc2\nc3_fixed\n");

    let out = ok(ord_command(&ord, &["absorb"]));
    let stdout = text(&out.stdout);
    assert!(
        stdout.contains("absorbed 3 hunks into 3 revisions (rewrote 4 revisions)"),
        "unexpected absorb output:\n{stdout}"
    );

    // Working copy should now be clean relative to its parent.
    let status = ok(ord_command(&ord, &["status", "--json"]));
    let status_json = text(&status.stdout);
    assert!(
        status_json.contains("\"changes\":[]"),
        "working copy should be clean after absorbing all hunks: {status_json}"
    );

    // Inspect rewritten stack: @ -> c3' -> c2' -> c1'
    let new_view = load_view(&ord);
    let new_wc = load_change(&ord, &new_view.working_copy);
    let new_c3_id = &new_wc.parents[0];
    let new_c3 = load_change(&ord, new_c3_id);
    let new_c2_id = &new_c3.parents[0];
    let new_c2 = load_change(&ord, new_c2_id);
    let new_c1_id = &new_c2.parents[0];
    let new_c1 = load_change(&ord, new_c1_id);

    // ChangeIds preserved and predecessors linked.
    assert_eq!(new_c1.id, c1_change_id);
    assert_eq!(new_c2.id, c2_change_id);
    assert_eq!(new_c3.id, c3_change_id);
    assert_eq!(new_c1.predecessors, vec![c1]);
    assert_eq!(new_c2.predecessors, vec![c2]);
    assert_eq!(new_c3.predecessors, vec![c3]);

    // Each ancestor received only its own fixup.
    assert_eq!(
        read_file_at(&ord, new_c1_id, "a.txt").as_deref(),
        Some(&b"a1\na2_fixed\na3\n"[..])
    );
    assert_eq!(read_file_at(&ord, new_c1_id, "b.txt"), None);
    assert_eq!(
        read_file_at(&ord, new_c2_id, "b.txt").as_deref(),
        Some(&b"b1_fixed\nb2\nb3\n"[..])
    );
    assert_eq!(read_file_at(&ord, new_c2_id, "c.txt"), None);
    assert_eq!(
        read_file_at(&ord, new_c3_id, "c.txt").as_deref(),
        Some(&b"c1\nc2\nc3_fixed\n"[..])
    );

    // Single atomic op_type::ABSORB recorded, visible in op log, and passes `ord verify`.
    inspect_read_only(&ord, |_repo, idx| {
        let last = idx.ops().last().unwrap();
        assert_eq!(last.op_type, op_type::ABSORB);
    });
    let op_log = text(&ok(ord_command(&ord, &["log", "--ops"])).stdout);
    assert!(
        op_log.contains("absorb"),
        "op log should name absorb:\n{op_log}"
    );
    ok(ord_command(&ord, &["verify"]));
}

#[test]
fn absorb_handles_pure_insertions_strictly_by_adjacent_lines() {
    let ord = OrdHarness::new("absorb_pure_insertions");
    init_repo(&ord);

    write_work(&ord, "doc.txt", b"a1\na2\na3\n");
    save_repo(&ord, "add a lines");
    let c1 = load_change(&ord, &load_view(&ord).working_copy).parents[0].clone();

    write_work(&ord, "doc.txt", b"a1\na2\na3\nb1\nb2\n");
    save_repo(&ord, "add b lines");

    // 1) insert at top (file boundary -> skip)
    // 2) insert between a1 and a2 (both from c1 -> absorb into c1)
    // 3) insert between a3 and b1 (different ancestors -> skip)
    write_work(
        &ord,
        "doc.txt",
        b"top\na1\nmid_a\na2\na3\nbetween_ab\nb1\nb2\n",
    );

    let out = ok(ord_command(&ord, &["absorb", "--json"]));
    let json = text(&out.stdout);
    assert!(
        json.starts_with("{\"schema\":\"ordinality.cli.v1\",\"command\":\"absorb\",\"ok\":true,"),
        "unexpected JSON envelope: {json}"
    );
    assert!(
        json.contains(&format!(
            "\"target_revision\":\"{}\"",
            hex::encode(c1.digest())
        )),
        "expected mid_a to target c1: {json}"
    );
    assert_eq!(
        json.matches("\"reason\":\"ambiguous_insertion\"").count(),
        2,
        "expected 2 ambiguous_insertion skips: {json}"
    );

    // Verify c1' received mid_a and NOT top or between_ab.
    let new_view = load_view(&ord);
    let new_wc = load_change(&ord, &new_view.working_copy);
    let new_c2 = load_change(&ord, &new_wc.parents[0]);
    let new_c1_id = &new_c2.parents[0];
    assert_eq!(
        read_file_at(&ord, new_c1_id, "doc.txt").as_deref(),
        Some(&b"a1\nmid_a\na2\na3\n"[..])
    );
    // Working copy still has all lines on disk.
    assert_eq!(
        read_work(&ord, "doc.txt"),
        b"top\na1\nmid_a\na2\na3\nbetween_ab\nb1\nb2\n"
    );
    ok(ord_command(&ord, &["verify"]));
}

#[test]
fn absorb_skips_ambiguous_binary_added_deleted_and_tagged_scope() {
    let ord = OrdHarness::new("absorb_skip_reasons");
    init_repo(&ord);

    write_work(&ord, "shared.txt", b"from_c1\n");
    write_work(&ord, "tagged.txt", b"orig_tagged\n");
    write_work(&ord, "bin.dat", b"\x00\x01\x02\x03");
    write_work(&ord, "del.txt", b"to_delete\n");
    save_repo(&ord, "base c1");
    let c1 = load_change(&ord, &load_view(&ord).working_copy).parents[0].clone();

    // Tag c1 so it is excluded from default `--into`.
    let c1_hex = hex::encode(c1.digest());
    ok(ord_command(&ord, &["tag", "set", "v1", "-r", &c1_hex]));

    write_work(&ord, "shared.txt", b"from_c1\nfrom_c2\n");
    write_work(&ord, "local.txt", b"local1\nlocal2\n");
    ok(ord_command(&ord, &["save", "-m", "local c2"]));

    // Working copy edits:
    // - local.txt: unambiguous & in scope -> absorbed into c2
    // - tagged.txt: unambiguous but c1 is tagged -> outside_scope
    // - shared.txt: replaces both lines from c1 and c2 -> ambiguous
    // - bin.dat: binary -> binary_file
    // - added.txt: new file -> added_file
    // - del.txt: deleted -> deleted_file
    write_work(&ord, "local.txt", b"local1_fixed\nlocal2\n");
    write_work(&ord, "tagged.txt", b"edited_tagged\n");
    write_work(&ord, "shared.txt", b"replaced_both\n");
    write_work(&ord, "bin.dat", b"\x00\x09\x08\x07");
    write_work(&ord, "added.txt", b"brand new\n");
    fs::remove_file(ord.work().join("del.txt")).unwrap();

    let out = ok(ord_command(&ord, &["absorb", "--json"]));
    let json = text(&out.stdout);
    assert!(
        json.contains("\"path\":\"local.txt\""),
        "local.txt should be absorbed: {json}"
    );
    assert!(
        json.contains("\"reason\":\"outside_scope\""),
        "tagged.txt should be outside_scope: {json}"
    );
    assert!(
        json.contains("\"reason\":\"ambiguous\""),
        "shared.txt should be ambiguous: {json}"
    );
    assert!(
        json.contains("\"reason\":\"binary_file\""),
        "bin.dat should be binary_file: {json}"
    );
    assert!(
        json.contains("\"reason\":\"added_file\""),
        "added.txt should be added_file: {json}"
    );
    assert!(
        json.contains("\"reason\":\"deleted_file\""),
        "del.txt should be deleted_file: {json}"
    );

    // Verify local.txt fix is in c2' while c1 was NOT rewritten.
    let new_view = load_view(&ord);
    let new_wc = load_change(&ord, &new_view.working_copy);
    let new_c2_id = &new_wc.parents[0];
    let new_c2 = load_change(&ord, new_c2_id);
    assert_eq!(new_c2.parents, vec![c1]);
    assert_eq!(
        read_file_at(&ord, new_c2_id, "local.txt").as_deref(),
        Some(&b"local1_fixed\nlocal2\n"[..])
    );

    // Explicit `--into` targeting c1 absorbs tagged.txt into c1.
    let out2 = ok(ord_command(&ord, &["absorb", "--into", &c1_hex]));
    let stdout2 = text(&out2.stdout);
    assert!(
        stdout2.contains("absorbed 1 hunk into 1 revision"),
        "expected tagged.txt to absorb with explicit --into:\n{stdout2}"
    );
    let final_view = load_view(&ord);
    let final_wc = load_change(&ord, &final_view.working_copy);
    let final_c2 = load_change(&ord, &final_wc.parents[0]);
    let final_c1_id = &final_c2.parents[0];
    assert_eq!(
        read_file_at(&ord, final_c1_id, "tagged.txt").as_deref(),
        Some(&b"edited_tagged\n"[..])
    );
    ok(ord_command(&ord, &["verify"]));
}

#[test]
fn absorb_dry_run_and_dry_run_json_leave_repo_and_files_unchanged() {
    let ord = OrdHarness::new("absorb_dry_run");
    init_repo(&ord);

    write_work(&ord, "a.txt", b"one\ntwo\n");
    save_repo(&ord, "add a");
    let c1 = load_change(&ord, &load_view(&ord).working_copy).parents[0].clone();

    write_work(&ord, "b.txt", b"alpha\nbeta\n");
    save_repo(&ord, "add b");

    write_work(&ord, "a.txt", b"one\nTWO\n");
    write_work(&ord, "new_file.txt", b"untracked\n");

    let ord_dir_before = snapshot_dir_tree(&ord.work().join(".ord"));
    let a_before = read_work(&ord, "a.txt");

    let text_out = ok(ord_command(&ord, &["absorb", "-n"]));
    let text_stdout = text(&text_out.stdout);
    assert!(
        text_stdout.contains("would absorb 1 hunk into 1 revision"),
        "unexpected dry-run text:\n{text_stdout}"
    );
    assert!(
        text_stdout.contains("would skip 1 hunk"),
        "expected skipped new_file.txt in dry-run text:\n{text_stdout}"
    );

    let json_out = ok(ord_command(&ord, &["absorb", "--dry-run", "--json"]));
    let json_stdout = text(&json_out.stdout);
    assert!(
        json_stdout.contains("\"dry_run\":true")
            && json_stdout.contains("\"operation_id\":null")
            && json_stdout.contains(&format!(
                "\"target_revision\":\"{}\"",
                hex::encode(c1.digest())
            ))
            && json_stdout.contains("\"reason\":\"added_file\""),
        "unexpected dry-run JSON:\n{json_stdout}"
    );

    // Neither `.ord` nor working copy files may change during `--dry-run`.
    let ord_dir_after = snapshot_dir_tree(&ord.work().join(".ord"));
    assert_eq!(
        ord_dir_before, ord_dir_after,
        ".ord mutated during --dry-run"
    );
    assert_eq!(read_work(&ord, "a.txt"), a_before);
}

#[test]
fn absorb_undo_restores_exact_prior_stack_and_working_copy() {
    let ord = OrdHarness::new("absorb_undo");
    init_repo(&ord);

    write_work(&ord, "a.txt", b"line1\nline2\n");
    save_repo(&ord, "add a");
    write_work(&ord, "b.txt", b"other\n");
    save_repo(&ord, "add b");

    write_work(&ord, "a.txt", b"line1\nline2_fix\n");
    // Snapshot working copy via `ord status` so `ord undo` returns right to this view.
    ok(ord_command(&ord, &["status"]));
    let view_before = load_view(&ord);

    ok(ord_command(&ord, &["absorb"]));
    let view_after = load_view(&ord);
    assert_ne!(view_after.working_copy, view_before.working_copy);

    // Single `ord undo` reverses the entire absorb operation.
    ok(ord_command(&ord, &["undo"]));
    let view_undone = load_view(&ord);
    assert_eq!(view_undone.working_copy, view_before.working_copy);
    assert_eq!(view_undone.branches(), view_before.branches());
    assert_eq!(read_work(&ord, "a.txt"), b"line1\nline2_fix\n");
    ok(ord_command(&ord, &["verify"]));
}

#[test]
fn absorb_from_non_wc_revision_replays_descendants_including_wc() {
    let ord = OrdHarness::new("absorb_from_rev");
    init_repo(&ord);

    write_work(&ord, "a.txt", b"x1\nx2\n");
    save_repo(&ord, "c1");
    let c1 = load_change(&ord, &load_view(&ord).working_copy).parents[0].clone();

    write_work(&ord, "a.txt", b"x1\nx2_fix\n");
    save_repo(&ord, "c2 fixup");
    let c2 = load_change(&ord, &load_view(&ord).working_copy).parents[0].clone();

    write_work(&ord, "b.txt", b"wc_file\n");

    let c2_hex = hex::encode(c2.digest());
    let out = ok(ord_command(&ord, &["absorb", "--from", &c2_hex]));
    let stdout = text(&out.stdout);
    assert!(
        stdout.contains("absorbed 1 hunk into 1 revision (rewrote 3 revisions)"),
        "unexpected absorb --from output:\n{stdout}"
    );

    let new_view = load_view(&ord);
    let new_wc = load_change(&ord, &new_view.working_copy);
    let new_c2 = load_change(&ord, &new_wc.parents[0]);
    let new_c1_id = &new_c2.parents[0];
    assert_eq!(load_change(&ord, new_c1_id).predecessors, vec![c1]);
    assert_eq!(
        read_file_at(&ord, new_c1_id, "a.txt").as_deref(),
        Some(&b"x1\nx2_fix\n"[..])
    );
    assert_eq!(read_work(&ord, "b.txt"), b"wc_file\n");
    ok(ord_command(&ord, &["verify"]));
}

#[test]
fn absorb_preserves_replay_conflicts_and_prints_resolve_hint() {
    let ord = OrdHarness::new("absorb_conflicts");
    init_repo(&ord);

    write_work(&ord, "a.txt", b"base_line\n");
    save_repo(&ord, "c1");
    let c1 = load_change(&ord, &load_view(&ord).working_copy).parents[0].clone();

    // Create a sibling branch `side` off `c1` that modifies the same line of `a.txt`.
    let side = create_commit(
        &ord,
        vec![c1],
        &[(b"a.txt", EntryKind::File, b"side_line\n")],
        "side change",
    );
    add_branch(&ord, b"side", side);

    // In the working copy on `c1`, edit `a.txt` differently so absorbing into `c1`
    // conflicts when replaying `side`.
    write_work(&ord, "a.txt", b"main_fix\n");

    let out = ok(ord_command(&ord, &["absorb"]));
    let stdout = text(&out.stdout);
    assert!(
        stdout.contains("conflicts:") && stdout.contains("ord resolve"),
        "expected conflict summary and ord resolve hint:\n{stdout}"
    );

    let new_view = load_view(&ord);
    let new_side = new_view
        .branches()
        .iter()
        .find(|(name, _)| name.as_slice() == b"side")
        .map(|(_, id)| id.clone())
        .expect("side branch should exist");
    assert_eq!(
        entry_kind_at(&ord, &new_side, "a.txt"),
        Some(EntryKind::Conflict),
        "replayed sibling branch should store conflict as first-class tree entry"
    );

    // Refusing to absorb from a conflicted revision.
    let new_side_hex = hex::encode(new_side.digest());
    let refused = ord_command(&ord, &["absorb", "--from", &new_side_hex])
        .output()
        .unwrap();
    assert!(!refused.status.success());
    let stderr = text(&refused.stderr);
    assert!(
        stderr.contains("unresolved conflict") && stderr.contains("ord resolve"),
        "expected conflict refusal message:\n{stderr}"
    );

    ok(ord_command(&ord, &["verify"]));
}

#[test]
fn absorb_respects_git_in_progress_guard_and_exports_colocated_git_refs() {
    let ord = OrdHarness::new("absorb_git_colocate");
    init_git(&ord, "false");
    ok(ord_command(&ord, &["init"]));

    write_work(&ord, "a.txt", b"hello\nworld\n");
    save_repo(&ord, "c1");
    write_work(&ord, "b.txt", b"second\n");
    save_repo(&ord, "c2");

    write_work(&ord, "a.txt", b"hello\nworld_fixed\n");

    // Simulate an active Git merge operation.
    let merge_head = ord.work().join(".git/MERGE_HEAD");
    fs::write(&merge_head, "0123456789abcdef0123456789abcdef01234567\n").unwrap();

    let blocked = ord_command(&ord, &["absorb"]).output().unwrap();
    assert!(
        !blocked.status.success(),
        "ord absorb should refuse while Git merge is in progress"
    );

    // `--force` overrides the Git-in-progress guard (verified with `--dry-run --force`).
    let forced_dry = ok(ord_command(&ord, &["absorb", "--dry-run", "--force"]));
    assert!(
        text(&forced_dry.stdout).contains("would absorb 1 hunk into 1 revision"),
        "expected --force to override Git-in-progress guard"
    );

    fs::remove_file(&merge_head).unwrap();
    ok(ord_command(&ord, &["absorb"]));

    // Verify colocated Git branch head matches the absorbed content.
    let git_show = git_ok(&ord, &["show", "HEAD:a.txt"]);
    assert_eq!(text(&git_show), "hello\nworld_fixed\n");
    ok(ord_command(&ord, &["verify"]));
}
