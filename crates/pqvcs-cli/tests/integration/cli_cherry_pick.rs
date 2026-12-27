//! CLI integration tests for `ord cherry-pick` (and its `ord pick` alias).

use std::fs;

use pqvcs_cli::keys::device_signer;
use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, EntryKind, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_keystore::KeyStore;

use pqvcs_cli_test_support::fixture::Hist;
use pqvcs_cli_test_support::{
    current_view, inspect_read_only, load_change as load_change_from_repo, read_work, text,
    write_work, OrdHarness,
};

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

fn set_branch_and_wc(
    ord: &OrdHarness,
    branch_name: &[u8],
    tip: ObjectId,
    new_wc_parent: Option<ObjectId>,
) -> ObjectId {
    let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let keys = KeyStore::file(ord.key_dir());
    let signer = device_signer(&repo, &keys, &mut Vec::new()).unwrap();
    let view = View::decode(&repo.store().get(idx.current_view().unwrap()).unwrap()).unwrap();
    let mut branches = view.branches().to_vec();
    branches.retain(|(n, _)| n.as_slice() != branch_name);
    branches.push((branch_name.to_vec(), tip.clone()));
    let (wc_id, created) = if let Some(parent_id) = new_wc_parent {
        let parent_change = Change::decode(&repo.store().get(&parent_id).unwrap()).unwrap();
        let wc = Change {
            id: ChangeId::random().unwrap(),
            parents: vec![parent_id],
            predecessors: Vec::new(),
            tree: parent_change.tree,
            description: Vec::new(),
            time: SystemClock.now(),
        };
        let wc_id = repo.store().put(&wc.encode().unwrap()).unwrap();
        (wc_id.clone(), vec![wc_id])
    } else {
        let cur = Change::decode(&repo.store().get(view.default_working_copy()).unwrap()).unwrap();
        let wc = Change {
            id: cur.id,
            parents: cur.parents,
            predecessors: vec![view.default_working_copy().clone()],
            tree: cur.tree,
            description: cur.description,
            time: SystemClock.now(),
        };
        let wc_id = repo.store().put(&wc.encode().unwrap()).unwrap();
        (wc_id.clone(), vec![wc_id])
    };
    let next_view = View::new(wc_id.clone(), branches).unwrap();
    record(
        &repo,
        &mut idx,
        &signer,
        op_type::RESTORE,
        &next_view,
        &created,
        None,
    )
    .unwrap();
    let old_wc = Change::decode(&repo.store().get(view.default_working_copy()).unwrap()).unwrap();
    let new_wc = Change::decode(&repo.store().get(&wc_id).unwrap()).unwrap();
    if old_wc.tree != new_wc.tree {
        pqvcs_cli::wc::checkout::begin(&repo, &old_wc.tree, &new_wc.tree).unwrap();
        pqvcs_cli::wc::checkout::checkout(&repo, &mut idx, &signer, &old_wc.tree, &new_wc.tree)
            .unwrap();
    }
    wc_id
}

/// Creates a commit with explicit `parents`, `files`, and `description`,
/// returning its revision ID.
fn create_commit(
    ord: &OrdHarness,
    parents: Vec<ObjectId>,
    files: &[(&[u8], EntryKind, &[u8])],
    description: &str,
) -> ObjectId {
    let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
    let mut flat = std::collections::BTreeMap::new();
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
    let tree = pqvcs_cli::wc::build_tree(repo.store(), &flat).unwrap();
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

fn verify_ok(ord: &OrdHarness) {
    let out = ord.run_in_process(["verify"]);
    assert!(
        out.status.success(),
        "ord verify failed:\nstdout: {}\nstderr: {}",
        text(&out.stdout),
        text(&out.stderr)
    );
}

#[test]
fn cherry_pick_and_pick_alias_advance_active_branch_and_undo() {
    let ord = OrdHarness::shared("cherry-pick-single");
    init_repo(&ord);

    write_work(&ord, "base.txt", b"base\n");
    save_repo(&ord, "base");
    let base_id = load_view(&ord).branch(b"main").unwrap().clone();

    write_work(&ord, "main.txt", b"main\n");
    save_repo(&ord, "main");
    let main_id = load_view(&ord).branch(b"main").unwrap().clone();

    let fix_id = create_commit(
        &ord,
        vec![base_id],
        &[
            (b"base.txt", EntryKind::File, b"base\n"),
            (b"fix.txt", EntryKind::File, b"hotfix\n"),
        ],
        "hotfix",
    );
    set_branch_and_wc(&ord, b"fix", fix_id.clone(), None);

    let orig_fix = load_change(&ord, &fix_id);
    let before_view = load_view(&ord);

    let out = ord.run_in_process(["cherry-pick", "fix"]);
    assert!(
        out.status.success(),
        "cherry-pick failed: {}",
        text(&out.stderr)
    );
    assert!(
        text(&out.stdout).contains("cherry-picked "),
        "{}",
        text(&out.stdout)
    );

    let after_view = load_view(&ord);
    // Source branch `fix` is untouched; active branch `main` advanced to the new commit.
    assert_eq!(after_view.branch(b"fix"), Some(&fix_id));
    let new_main_id = after_view.branch(b"main").unwrap().clone();
    assert_ne!(new_main_id, main_id);
    assert_ne!(new_main_id, fix_id);

    let picked = load_change(&ord, &new_main_id);
    assert_ne!(picked.id, orig_fix.id);
    assert!(picked.predecessors.is_empty());
    assert_eq!(picked.parents, vec![main_id.clone()]);
    assert_eq!(picked.description, b"hotfix");

    // Fresh empty working copy sits on top of the advanced branch tip.
    let wc = load_change(&ord, after_view.default_working_copy());
    assert_ne!(*after_view.default_working_copy(), new_main_id);
    assert_eq!(wc.parents, vec![new_main_id.clone()]);
    assert_eq!(wc.tree, picked.tree);
    assert!(wc.description.is_empty());
    assert_eq!(read_work(&ord, "main.txt"), b"main\n");
    assert_eq!(read_work(&ord, "fix.txt"), b"hotfix\n");

    let ops = ord.run_in_process(["log", "--ops"]);
    assert!(ops.status.success());
    assert!(text(&ops.stdout).contains("duplicate"));
    verify_ok(&ord);

    // Undo restores prior View, branch tip, and working copy in one step.
    assert!(ord.run_in_process(["undo"]).status.success());
    assert_eq!(load_view(&ord), before_view);
    assert!(!ord.work().join("fix.txt").exists());
    verify_ok(&ord);

    // Visible alias `ord pick` behaves identically.
    let pick_out = ord.run_in_process(["pick", "fix"]);
    assert!(
        pick_out.status.success(),
        "pick alias failed: {}",
        text(&pick_out.stderr)
    );
    let picked_view = load_view(&ord);
    let alias_main = picked_view.branch(b"main").unwrap().clone();
    assert_ne!(alias_main, main_id);
    assert_eq!(load_change(&ord, &alias_main).parents, vec![main_id]);
    assert_eq!(
        load_change(&ord, picked_view.default_working_copy()).parents,
        vec![alias_main]
    );
    assert_eq!(read_work(&ord, "fix.txt"), b"hotfix\n");
    verify_ok(&ord);
}

#[test]
fn cherry_pick_multiple_disconnected_commits_chains_linearly_in_argument_order() {
    let ord = OrdHarness::shared("cherry-pick-linear");
    init_repo(&ord);

    write_work(&ord, "base.txt", b"base\n");
    save_repo(&ord, "base");
    let base_id = load_view(&ord).branch(b"main").unwrap().clone();

    write_work(&ord, "main.txt", b"main\n");
    save_repo(&ord, "main");
    let main_id = load_view(&ord).branch(b"main").unwrap().clone();

    let fix_a = create_commit(
        &ord,
        vec![base_id.clone()],
        &[
            (b"base.txt", EntryKind::File, b"base\n"),
            (b"a.txt", EntryKind::File, b"from a\n"),
        ],
        "fix A",
    );
    let fix_b = create_commit(
        &ord,
        vec![base_id],
        &[
            (b"base.txt", EntryKind::File, b"base\n"),
            (b"b.txt", EntryKind::File, b"from b\n"),
        ],
        "fix B",
    );
    set_branch_and_wc(&ord, b"fix-a", fix_a, None);
    set_branch_and_wc(&ord, b"fix-b", fix_b, None);

    // Request fix-b before fix-a to prove argument order is preserved linearly.
    let out = ord.run_in_process(["cherry-pick", "fix-b", "fix-a"]);
    assert!(
        out.status.success(),
        "linear cherry-pick failed: {}",
        text(&out.stderr)
    );

    let after_view = load_view(&ord);
    let tip_id = after_view.branch(b"main").unwrap().clone();
    let pick2 = load_change(&ord, &tip_id);
    assert_eq!(pick2.description, b"fix A");
    assert_eq!(pick2.parents.len(), 1);

    let pick1_id = pick2.parents[0].clone();
    let pick1 = load_change(&ord, &pick1_id);
    assert_eq!(pick1.description, b"fix B");
    assert_eq!(pick1.parents, vec![main_id]);

    let wc = load_change(&ord, after_view.default_working_copy());
    assert_eq!(wc.parents, vec![tip_id]);
    assert!(wc.description.is_empty());
    assert_eq!(read_work(&ord, "main.txt"), b"main\n");
    assert_eq!(read_work(&ord, "a.txt"), b"from a\n");
    assert_eq!(read_work(&ord, "b.txt"), b"from b\n");
    verify_ok(&ord);
}

#[test]
fn cherry_pick_onto_dirty_working_copy_and_detached_head() {
    let ord = OrdHarness::shared("cherry-pick-dirty-detached");
    init_repo(&ord);

    write_work(&ord, "base.txt", b"base\n");
    save_repo(&ord, "base");
    let base_id = load_view(&ord).branch(b"main").unwrap().clone();

    write_work(&ord, "main.txt", b"main\n");
    save_repo(&ord, "main");
    let main_id = load_view(&ord).branch(b"main").unwrap().clone();

    let fix_id = create_commit(
        &ord,
        vec![base_id],
        &[
            (b"base.txt", EntryKind::File, b"base\n"),
            (b"fix.txt", EntryKind::File, b"hotfix\n"),
        ],
        "hotfix",
    );
    set_branch_and_wc(&ord, b"fix", fix_id, None);

    // 1. Dirty working copy: replay directly onto `@` rather than unwrapping onto `main`.
    write_work(&ord, "wip.txt", b"work in progress\n");
    let out = ord.run_in_process(["cherry-pick", "fix"]);
    assert!(
        out.status.success(),
        "dirty cherry-pick failed: {}",
        text(&out.stderr)
    );
    let dirty_view = load_view(&ord);
    assert_eq!(dirty_view.branch(b"main"), Some(&main_id));
    let wc_after = load_change(&ord, dirty_view.default_working_copy());
    let picked_id = wc_after.parents[0].clone();
    let picked = load_change(&ord, &picked_id);
    assert_eq!(picked.description, b"hotfix");
    assert_ne!(picked.parents[0], main_id);
    assert_eq!(
        load_change(&ord, &picked.parents[0]).parents,
        vec![main_id.clone()]
    );
    assert_eq!(read_work(&ord, "wip.txt"), b"work in progress\n");
    assert_eq!(read_work(&ord, "fix.txt"), b"hotfix\n");
    verify_ok(&ord);

    // Undo back to clean main, then detach HEAD and cherry-pick.
    assert!(ord.run_in_process(["undo"]).status.success());
    assert!(ord.run_in_process(["restore"]).status.success());
    let detach = ord.run_in_process(["switch", "--detach", "main"]);
    assert!(
        detach.status.success(),
        "switch --detach failed: {}",
        text(&detach.stderr)
    );
    let detached_pick = ord.run_in_process(["cherry-pick", "fix"]);
    assert!(
        detached_pick.status.success(),
        "detached cherry-pick failed: {}",
        text(&detached_pick.stderr)
    );
    let detached_view = load_view(&ord);
    assert_eq!(detached_view.branch(b"main"), Some(&main_id));
    let detached_wc = load_change(&ord, detached_view.default_working_copy());
    let detached_picked = load_change(&ord, &detached_wc.parents[0]);
    assert_eq!(detached_picked.parents, vec![main_id]);
    assert_eq!(detached_picked.description, b"hotfix");
    assert_eq!(read_work(&ord, "fix.txt"), b"hotfix\n");
    verify_ok(&ord);
}

#[test]
fn cherry_pick_no_commit_applies_to_working_copy_in_place_without_moving_branches() {
    let ord = OrdHarness::shared("cherry-pick-no-commit");
    init_repo(&ord);

    write_work(&ord, "base.txt", b"base\n");
    save_repo(&ord, "base");
    let base_id = load_view(&ord).branch(b"main").unwrap().clone();

    write_work(&ord, "main.txt", b"main\n");
    save_repo(&ord, "main");
    let main_id = load_view(&ord).branch(b"main").unwrap().clone();

    let fix_a = create_commit(
        &ord,
        vec![base_id.clone()],
        &[
            (b"base.txt", EntryKind::File, b"base\n"),
            (b"a.txt", EntryKind::File, b"from a\n"),
        ],
        "fix A",
    );
    let fix_b = create_commit(
        &ord,
        vec![base_id],
        &[
            (b"base.txt", EntryKind::File, b"base\n"),
            (b"b.txt", EntryKind::File, b"from b\n"),
        ],
        "fix B",
    );
    set_branch_and_wc(&ord, b"fix-a", fix_a.clone(), None);
    set_branch_and_wc(&ord, b"fix-b", fix_b.clone(), None);

    // Give `@` a description so we verify it is preserved in place.
    assert!(ord
        .run_in_process(["describe", "-m", "wip draft"])
        .status
        .success());
    let before_view = load_view(&ord);
    let before_wc = load_change(&ord, before_view.default_working_copy());

    let out = ord.run_in_process(["cherry-pick", "--no-commit", "fix-a", "fix-b"]);
    assert!(
        out.status.success(),
        "cherry-pick --no-commit failed: {}",
        text(&out.stderr)
    );

    let after_view = load_view(&ord);
    assert_eq!(after_view.branch(b"main"), Some(&main_id));
    assert_eq!(after_view.branch(b"fix-a"), Some(&fix_a));
    assert_eq!(after_view.branch(b"fix-b"), Some(&fix_b));

    let after_wc = load_change(&ord, after_view.default_working_copy());
    assert_eq!(after_wc.id, before_wc.id);
    assert_eq!(after_wc.parents, before_wc.parents);
    assert_eq!(after_wc.description, b"wip draft");
    assert_eq!(
        after_wc.predecessors,
        vec![before_view.default_working_copy().clone()]
    );
    assert_eq!(read_work(&ord, "a.txt"), b"from a\n");
    assert_eq!(read_work(&ord, "b.txt"), b"from b\n");

    let ops = ord.run_in_process(["log", "--ops"]);
    assert!(ops.status.success());
    assert!(text(&ops.stdout).contains("restore"));
    verify_ok(&ord);

    assert!(ord.run_in_process(["undo"]).status.success());
    assert_eq!(load_view(&ord), before_view);
    assert!(!ord.work().join("a.txt").exists());
    assert!(!ord.work().join("b.txt").exists());
    verify_ok(&ord);
}

#[test]
fn cherry_pick_dry_run_and_json_preserve_repo_state() {
    let ord = OrdHarness::shared("cherry-pick-dry-run-json");
    init_repo(&ord);

    write_work(&ord, "base.txt", b"base\n");
    save_repo(&ord, "base");
    let base_id = load_view(&ord).branch(b"main").unwrap().clone();

    write_work(&ord, "main.txt", b"main\n");
    save_repo(&ord, "main");
    let main_id = load_view(&ord).branch(b"main").unwrap().clone();

    let fix_id = create_commit(
        &ord,
        vec![base_id],
        &[
            (b"base.txt", EntryKind::File, b"base\n"),
            (b"fix.txt", EntryKind::File, b"hotfix\n"),
        ],
        "hotfix",
    );
    set_branch_and_wc(&ord, b"fix", fix_id, None);

    let before_view = load_view(&ord);
    let before_oplog = fs::read(ord.work().join(".ord/oplog")).unwrap();
    let count_objects = |root: &std::path::Path| -> usize {
        let mut stack = vec![root.join(".ord/objects")];
        let mut count = 0usize;
        while let Some(dir) = stack.pop() {
            if let Ok(entries) = fs::read_dir(dir) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path.is_dir() {
                        stack.push(path);
                    } else {
                        count += 1;
                    }
                }
            }
        }
        count
    };
    let before_objects = count_objects(&ord.work());

    let dry_text = ord.run_in_process(["cherry-pick", "--dry-run", "fix"]);
    assert!(
        dry_text.status.success(),
        "cherry-pick --dry-run failed: {}",
        text(&dry_text.stderr)
    );
    assert!(
        text(&dry_text.stdout).contains("would cherry-pick "),
        "{}",
        text(&dry_text.stdout)
    );

    let dry_json = ord.run_in_process(["cherry-pick", "-n", "--json", "fix"]);
    assert!(
        dry_json.status.success(),
        "cherry-pick -n --json failed: {}",
        text(&dry_json.stderr)
    );
    let dry_stdout = text(&dry_json.stdout);
    assert!(
        dry_stdout.contains("\"command\":\"cherry-pick\",\"ok\":true"),
        "{dry_stdout}"
    );
    assert!(
        dry_stdout.contains(
            "\"schema\":\"pqvcs/cherry-pick/v1\",\"dry_run\":true,\"no_commit\":false,\"advanced_branch\":\"main\""
        ),
        "{dry_stdout}"
    );

    // Verify `.ord/oplog`, `.ord/objects`, `View`, and working copy are completely untouched.
    assert_eq!(load_view(&ord), before_view);
    assert_eq!(
        fs::read(ord.work().join(".ord/oplog")).unwrap(),
        before_oplog
    );
    assert_eq!(count_objects(&ord.work()), before_objects);
    assert!(!ord.work().join("fix.txt").exists());

    // Now run real `--json` cherry-pick and check payload.
    let real_json = ord.run_in_process(["cherry-pick", "--json", "fix"]);
    assert!(
        real_json.status.success(),
        "cherry-pick --json failed: {}",
        text(&real_json.stderr)
    );
    let real_stdout = text(&real_json.stdout);
    assert!(
        real_stdout.contains("\"command\":\"cherry-pick\",\"ok\":true"),
        "{real_stdout}"
    );
    assert!(
        real_stdout
            .contains("\"schema\":\"pqvcs/cherry-pick/v1\",\"dry_run\":false,\"no_commit\":false"),
        "{real_stdout}"
    );
    assert!(
        real_stdout.contains("\"advanced_branch\":\"main\""),
        "{real_stdout}"
    );
    assert!(
        real_stdout.contains("\"created_revisions\":["),
        "{real_stdout}"
    );
    assert_ne!(load_view(&ord).branch(b"main"), Some(&main_id));
    verify_ok(&ord);
}

#[test]
fn cherry_pick_conflicts_surface_resolve_hints_reject_existing_conflicts_and_undo() {
    let ord = OrdHarness::shared("cherry-pick-conflicts");
    init_repo(&ord);

    write_work(&ord, "conflict.txt", b"a\nbase\nc\n");
    save_repo(&ord, "base");
    let base_id = load_view(&ord).branch(b"main").unwrap().clone();

    write_work(&ord, "conflict.txt", b"a\nours\nc\n");
    save_repo(&ord, "ours");
    let ours_id = load_view(&ord).branch(b"main").unwrap().clone();

    let theirs_id = create_commit(
        &ord,
        vec![base_id],
        &[(b"conflict.txt", EntryKind::File, b"a\ntheirs\nc\n")],
        "theirs",
    );
    set_branch_and_wc(&ord, b"theirs", theirs_id, None);
    let before_view = load_view(&ord);

    let out = ord.run_in_process(["cherry-pick", "theirs"]);
    assert!(
        out.status.success(),
        "conflicting cherry-pick failed: {}",
        text(&out.stderr)
    );
    let stdout = text(&out.stdout);
    assert!(stdout.contains("conflicts:"), "{stdout}");
    assert!(stdout.contains("conflict.txt"), "{stdout}");
    assert!(stdout.contains("ord resolve"), "{stdout}");

    let disk = text(&read_work(&ord, "conflict.txt"));
    assert!(disk.contains("<<<<<<< "), "{disk}");

    // Refuses to cherry-pick onto an already-conflicted base.
    let again = ord.run_in_process(["cherry-pick", "theirs"]);
    assert!(!again.status.success());
    assert!(
        text(&again.stderr).contains("unresolved conflict"),
        "{}",
        text(&again.stderr)
    );

    // Refuses to cherry-pick from an already-conflicted source revision.
    let conflicted_tip = load_view(&ord).branch(b"main").unwrap().clone();
    assert!(ord.run_in_process(["undo"]).status.success());
    assert_eq!(load_view(&ord), before_view);
    assert_eq!(load_view(&ord).branch(b"main"), Some(&ours_id));
    assert_eq!(read_work(&ord, "conflict.txt"), b"a\nours\nc\n");

    let pick_conflicted_source = ord.run_in_process(["cherry-pick", &conflicted_tip.render()]);
    assert!(!pick_conflicted_source.status.success());
    assert!(
        text(&pick_conflicted_source.stderr).contains("unresolved conflict"),
        "{}",
        text(&pick_conflicted_source.stderr)
    );
    verify_ok(&ord);
}
