//! End-to-end CLI integration tests for `ord revert`.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use pqvcs_cli::ops::OpIndex;
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli::wc::tree::{EmptyDirs, TreeCache};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, Conflict, ConflictOrigin, EntryKind, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use crate::cli_git_colocate::{git_ok, ok, ord_command};
use crate::common::fixture::Hist;
use crate::common::{
    current_view, inspect_read_only, load_change as load_change_from_repo, read_work, stderr,
    stdout, text, write_work, OrdHarness,
};
use crate::git_common::init_git;

fn init_repo(ord: &OrdHarness) {
    let mut hist = Hist::for_ord(ord);
    hist.init_wc();
    hist.close();
}

fn save_repo(ord: &OrdHarness, message: &str) -> ObjectId {
    let mut hist = Hist::open_ord(ord);
    hist.save_worktree(message);
    hist.close();
    let view = load_view(ord);
    let wc = load_change(ord, &view.working_copy);
    wc.parents[0].clone()
}

fn load_view(ord: &OrdHarness) -> View {
    inspect_read_only(ord, current_view)
}

fn load_change(ord: &OrdHarness, id: &ObjectId) -> Change {
    inspect_read_only(ord, |repo, _| load_change_from_repo(repo, id))
}

fn rev_hex(id: &ObjectId) -> String {
    hex::encode(id.digest())
}

fn collect_files(root: &Path) -> Vec<String> {
    let mut out = Vec::new();
    fn walk(base: &Path, dir: &Path, out: &mut Vec<String>) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(base, &path, out);
            } else if let Ok(rel) = path.strip_prefix(base) {
                out.push(rel.to_string_lossy().into_owned());
            }
        }
    }
    walk(root, root, &mut out);
    out.sort();
    out
}

#[test]
fn revert_single_human_save_preserves_later_edits_verifies_and_undoes() {
    let ord = OrdHarness::shared("revert-single-human");
    init_repo(&ord);

    write_work(&ord, "a.txt", b"v1\n");
    write_work(&ord, "keep.txt", b"base\n");
    let _r1 = save_repo(&ord, "add baseline");

    write_work(&ord, "a.txt", b"v2\n");
    write_work(&ord, "added.txt", b"temp\n");
    let r2 = save_repo(&ord, "faulty change");

    write_work(&ord, "keep.txt", b"later\n");
    let _r3 = save_repo(&ord, "later work");

    let out = ok(ord_command(&ord, &["revert", &rev_hex(&r2)]));
    let out_text = stdout(&out);
    assert!(out_text.contains("reverted "), "{out_text}");

    assert_eq!(read_work(&ord, "a.txt"), b"v1\n");
    assert!(!ord.work().join("added.txt").exists());
    assert_eq!(read_work(&ord, "keep.txt"), b"later\n");

    // Verify operation type is op_type::REVERT and description is default revert message.
    inspect_read_only(&ord, |repo, idx| {
        let last_op = idx.ops().last().expect("at least one op");
        assert_eq!(last_op.op_type, op_type::REVERT);
        let view = current_view(repo, idx);
        let wc = load_change_from_repo(repo, &view.working_copy);
        assert_eq!(
            String::from_utf8_lossy(&wc.description),
            "Revert \"faulty change\""
        );
    });

    // `ord op log` names the operation "revert".
    let op_log = ok(ord_command(&ord, &["op", "log"]));
    assert!(stdout(&op_log).contains("revert"), "{}", stdout(&op_log));

    // `ord verify` passes offline.
    ok(ord_command(&ord, &["verify"]));

    // `ord undo` reverses the revert in one step.
    ok(ord_command(&ord, &["undo"]));
    assert_eq!(read_work(&ord, "a.txt"), b"v2\n");
    assert_eq!(read_work(&ord, "added.txt"), b"temp\n");
    assert_eq!(read_work(&ord, "keep.txt"), b"later\n");
}

#[test]
fn revert_multiple_revisions_in_reverse_topo_order_into_dest() {
    let ord = OrdHarness::shared("revert-multi-into");
    init_repo(&ord);

    write_work(&ord, "seq.txt", b"line1\n");
    let _r1 = save_repo(&ord, "step 1");

    write_work(&ord, "seq.txt", b"line1\nline2\n");
    let r2 = save_repo(&ord, "step 2");

    write_work(&ord, "seq.txt", b"line1\nline2\nline3\n");
    let r3 = save_repo(&ord, "step 3");

    write_work(&ord, "extra.txt", b"keep-me\n");
    let r4 = save_repo(&ord, "step 4");

    // Pass R2 before R3; reverse topological ordering must invert R3 first, then R2,
    // avoiding conflicts and chaining two signed Changes onto R4 under one REVERT op.
    let out = ok(ord_command(
        &ord,
        &[
            "revert",
            &rev_hex(&r2),
            &rev_hex(&r3),
            "--into",
            &rev_hex(&r4),
        ],
    ));
    let out_text = stdout(&out);
    assert_eq!(out_text.lines().count(), 2, "{out_text}");
    assert_eq!(read_work(&ord, "seq.txt"), b"line1\n");
    assert_eq!(read_work(&ord, "extra.txt"), b"keep-me\n");

    inspect_read_only(&ord, |repo, idx| {
        let last_op = idx.ops().last().expect("op");
        assert_eq!(last_op.op_type, op_type::REVERT);
        let view = current_view(repo, idx);
        let tip = load_change_from_repo(repo, &view.working_copy);
        assert_eq!(
            String::from_utf8_lossy(&tip.description),
            "Revert \"step 2\""
        );
        assert_eq!(tip.parents.len(), 1);
        let first_inv = load_change_from_repo(repo, &tip.parents[0]);
        assert_eq!(
            String::from_utf8_lossy(&first_inv.description),
            "Revert \"step 3\""
        );
        assert_eq!(first_inv.parents, vec![r4.clone()]);
    });

    ok(ord_command(&ord, &["verify"]));
}

#[test]
fn revert_no_save_and_path_filtering_include_and_exclude() {
    let ord = OrdHarness::shared("revert-no-save-paths");
    init_repo(&ord);

    write_work(&ord, "a.txt", b"a1\n");
    write_work(&ord, "b.txt", b"b1\n");
    write_work(&ord, "dir/c.txt", b"c1\n");
    let _r1 = save_repo(&ord, "v1");

    write_work(&ord, "a.txt", b"a2\n");
    write_work(&ord, "b.txt", b"b2\n");
    write_work(&ord, "dir/c.txt", b"c2\n");
    let r2 = save_repo(&ord, "v2");

    let wc_before = load_change(&ord, &load_view(&ord).working_copy);

    // Apply only `a.txt` and `dir` into `@` using `--no-save`.
    ok(ord_command(
        &ord,
        &["revert", &rev_hex(&r2), "--no-save", "--", "a.txt", "dir"],
    ));

    assert_eq!(read_work(&ord, "a.txt"), b"a1\n");
    assert_eq!(read_work(&ord, "dir/c.txt"), b"c1\n");
    assert_eq!(read_work(&ord, "b.txt"), b"b2\n");

    let wc_after = load_change(&ord, &load_view(&ord).working_copy);
    // Folded directly into working copy: same ChangeId and same parents.
    assert_eq!(wc_after.id, wc_before.id);
    assert_eq!(wc_after.parents, wc_before.parents);

    // Undo and test `--exclude`.
    ok(ord_command(&ord, &["undo"]));
    assert_eq!(read_work(&ord, "a.txt"), b"a2\n");

    ok(ord_command(
        &ord,
        &["revert", &rev_hex(&r2), "--exclude", "b.txt"],
    ));
    assert_eq!(read_work(&ord, "a.txt"), b"a1\n");
    assert_eq!(read_work(&ord, "dir/c.txt"), b"c1\n");
    assert_eq!(read_work(&ord, "b.txt"), b"b2\n");

    // Nonexistent include path fails cleanly.
    let bad = ord.run(["revert", &rev_hex(&r2), "--", "does-not-exist.txt"]);
    assert_ne!(bad.status.code(), Some(0));
}

#[test]
fn revert_conflict_records_revert_origin_resolves_and_refuses_conflicted_target() {
    let ord = OrdHarness::shared("revert-conflict");
    init_repo(&ord);

    write_work(&ord, "f.txt", b"line1\n");
    let _r1 = save_repo(&ord, "base");

    write_work(&ord, "f.txt", b"line2\n");
    let r2 = save_repo(&ord, "change to revert");

    write_work(&ord, "f.txt", b"line3\n");
    let _r3 = save_repo(&ord, "overlapping edit");

    let out = ok(ord_command(&ord, &["revert", &rev_hex(&r2)]));
    let out_text = stdout(&out);
    assert!(out_text.contains("conflicts:"), "{out_text}");
    assert!(out_text.contains("f.txt"), "{out_text}");
    assert!(out_text.contains("ord resolve"), "{out_text}");

    // Verify materialized file contains revert diff3 markers.
    let on_disk = String::from_utf8(read_work(&ord, "f.txt")).expect("utf8");
    assert!(
        on_disk.contains(concat!("<<<", "<<<< ours (destination)\n")),
        "{on_disk}"
    );
    assert!(
        on_disk.contains(concat!("|||", "|||| base (reverted)\n")),
        "{on_disk}"
    );
    assert!(
        on_disk.contains(concat!(">>>", ">>>> theirs (parent of reverted)\n")),
        "{on_disk}"
    );

    // Verify stored Conflict object has ConflictOrigin::Revert.
    inspect_read_only(&ord, |repo, idx| {
        let view = current_view(repo, idx);
        let wc = load_change_from_repo(repo, &view.working_copy);
        let mut cache = TreeCache::new(repo.store());
        let mut flat = BTreeMap::new();
        cache
            .flatten(&wc.tree, &mut flat, None, EmptyDirs::Omit)
            .expect("flatten");
        let entry = flat.get(b"f.txt".as_slice()).expect("f.txt entry");
        assert_eq!(entry.kind, EntryKind::Conflict);
        let conflict = Conflict::decode(&repo.store().get(&entry.target).unwrap()).unwrap();
        assert_eq!(conflict.origin, ConflictOrigin::Revert);
    });

    // `ord verify` validates op_type::REVERT and ConflictOrigin::Revert offline.
    ok(ord_command(&ord, &["verify"]));

    // `ord resolve --list` displays the revert conflict.
    let list = ok(ord_command(&ord, &["resolve", "--list"]));
    let list_text = stdout(&list);
    assert!(list_text.contains("f.txt"), "{list_text}");
    assert!(list_text.contains("revert"), "{list_text}");

    // Refuses reverting onto a destination that already contains unresolved conflicts.
    let refused = ord.run(["revert", &rev_hex(&r2)]);
    assert_ne!(refused.status.code(), Some(0));
    assert!(
        stderr(&refused).contains("unresolved conflict"),
        "{}",
        stderr(&refused)
    );

    // `ord resolve --take theirs f.txt` resolves cleanly to the parent of r2 ("line1\n").
    ok(ord_command(&ord, &["resolve", "--take", "theirs", "f.txt"]));
    assert_eq!(read_work(&ord, "f.txt"), b"line1\n");
    let list_after = ok(ord_command(&ord, &["resolve", "--list"]));
    assert!(
        stdout(&list_after).contains("no conflicts"),
        "{}",
        stdout(&list_after)
    );
}

#[test]
fn revert_dry_run_and_json_preserve_repo_state() {
    let ord = OrdHarness::shared("revert-dry-run-json");
    init_repo(&ord);

    write_work(&ord, "f.txt", b"v1\n");
    let _r1 = save_repo(&ord, "v1");

    write_work(&ord, "f.txt", b"v2\n");
    let r2 = save_repo(&ord, "v2");

    let ord_dir = ord.work().join(".ord");
    let oplog_before = fs::read(ord_dir.join("oplog")).expect("oplog");
    let wc_state_before = fs::read(ord_dir.join("wc-state")).expect("wc-state");
    let objects_before = collect_files(&ord_dir.join("objects"));

    // Plain-text `--dry-run`.
    let dry = ok(ord_command(&ord, &["revert", &rev_hex(&r2), "--dry-run"]));
    let dry_text = stdout(&dry);
    assert!(dry_text.contains("would revert "), "{dry_text}");
    assert!(dry_text.contains("revert f.txt"), "{dry_text}");

    // JSON `--dry-run --json`.
    let dry_json = ord.run(["revert", &rev_hex(&r2), "--dry-run", "--json"]);
    assert_eq!(dry_json.status.code(), Some(0), "{}", stderr(&dry_json));
    let dry_json_text = stdout(&dry_json);
    assert!(
        dry_json_text.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"revert\",\"ok\":true,\"data\":{"
        ),
        "{dry_json_text}"
    );
    assert!(
        dry_json_text.contains("\"dry_run\":true"),
        "{dry_json_text}"
    );
    assert!(
        dry_json_text.contains("\"operation\":null"),
        "{dry_json_text}"
    );
    assert!(
        dry_json_text.contains("{\"action\":\"revert\",\"path\":\"f.txt\"}"),
        "{dry_json_text}"
    );

    // Nothing on disk or in `.ord` changed.
    assert_eq!(
        fs::read(ord_dir.join("oplog")).expect("oplog"),
        oplog_before
    );
    assert_eq!(
        fs::read(ord_dir.join("wc-state")).expect("wc-state"),
        wc_state_before
    );
    assert_eq!(collect_files(&ord_dir.join("objects")), objects_before);
    assert_eq!(read_work(&ord, "f.txt"), b"v2\n");

    // Real execution with `--json`.
    let real_json = ord.run(["revert", &rev_hex(&r2), "--json"]);
    assert_eq!(real_json.status.code(), Some(0), "{}", stderr(&real_json));
    let real_json_text = stdout(&real_json);
    assert!(
        real_json_text.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"revert\",\"ok\":true,\"data\":{"
        ),
        "{real_json_text}"
    );
    assert!(
        real_json_text.contains("\"dry_run\":false"),
        "{real_json_text}"
    );
    assert!(
        !real_json_text.contains("\"operation\":null"),
        "{real_json_text}"
    );
    assert_eq!(read_work(&ord, "f.txt"), b"v1\n");
}

#[test]
fn revert_single_save_inside_agent_run_preserves_other_run_saves() {
    let ord = OrdHarness::shared("revert-agent-single-save");
    init_repo(&ord);

    write_work(&ord, "a.txt", b"a0\n");
    write_work(&ord, "b.txt", b"b0\n");
    let _r0 = save_repo(&ord, "init files");

    // Run an agent that makes two separate `ord save` calls inside one Agent_Run.
    let ord_bin = crate::common::binary();
    let script = "printf 'a1\\n' > a.txt && \"$1\" save -m 'agent save 1' && printf 'b1\\n' > b.txt && \"$1\" save -m 'agent save 2'";
    let out = ord.run([
        "agent",
        "--",
        "sh",
        "-c",
        script,
        "--",
        ord_bin.to_str().expect("utf-8 ord binary path"),
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));

    // Locate the first save created during the agent run.
    let save1 = inspect_read_only(&ord, |repo, idx| {
        let view = current_view(repo, idx);
        let wc = load_change_from_repo(repo, &view.working_copy);
        let save2 = load_change_from_repo(repo, &wc.parents[0]);
        assert_eq!(String::from_utf8_lossy(&save2.description), "agent save 2");
        save2.parents[0].clone()
    });

    ok(ord_command(&ord, &["revert", &rev_hex(&save1)]));
    assert_eq!(read_work(&ord, "a.txt"), b"a0\n");
    assert_eq!(read_work(&ord, "b.txt"), b"b1\n");
    ok(ord_command(&ord, &["verify"]));
}

#[test]
fn revert_git_imported_commit_and_respects_git_in_progress_guard() {
    let ord = OrdHarness::shared("revert-git-imported");
    init_git(&ord, "false");

    write_work(&ord, "g.txt", b"g1\n");
    git_ok(&ord, &["add", "g.txt"]);
    git_ok(&ord, &["commit", "-m", "git 1"]);

    ok(ord_command(&ord, &["init"]));
    ok(ord_command(&ord, &["git", "colocate"]));

    write_work(&ord, "g.txt", b"g2\n");
    git_ok(&ord, &["add", "g.txt"]);
    git_ok(&ord, &["commit", "-m", "git 2"]);

    write_work(&ord, "other.txt", b"o3\n");
    git_ok(&ord, &["add", "other.txt"]);
    git_ok(&ord, &["commit", "-m", "git 3"]);

    ok(ord_command(&ord, &["git", "sync"]));

    // Find the imported revision for "git 2" (parent of "git 3").
    let git2_rev = {
        let repo = Repo::open(&ord.work(), LockMode::Read).expect("open");
        let (idx, _) = OpIndex::open_read_only(&repo).expect("idx");
        let view = current_view(&repo, &idx);
        let (_, git3_id) = view.branches().first().expect("imported git branch");
        let git3 = load_change_from_repo(&repo, git3_id);
        git3.parents[0].clone()
    };

    // Simulate an active Git merge; `ord revert` must refuse without `--force`.
    let head_sha = text(&git_ok(&ord, &["rev-parse", "HEAD"]));
    let merge_head = ord.work().join(".git").join("MERGE_HEAD");
    fs::write(&merge_head, head_sha.as_bytes()).expect("write MERGE_HEAD");

    let refused = ord.run(["revert", &rev_hex(&git2_rev)]);
    assert_ne!(refused.status.code(), Some(0));

    // With `--force`, it overrides the Git-in-progress guard and reverts `git 2`.
    ok(ord_command(
        &ord,
        &["revert", &rev_hex(&git2_rev), "--force"],
    ));
    let _ = fs::remove_file(&merge_head);

    assert_eq!(read_work(&ord, "g.txt"), b"g1\n");
    assert_eq!(read_work(&ord, "other.txt"), b"o3\n");
    ok(ord_command(&ord, &["verify"]));
}
