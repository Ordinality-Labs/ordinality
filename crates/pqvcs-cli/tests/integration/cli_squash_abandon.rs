//! CLI integration tests for `ord squash` and `ord abandon`, including
//! linear rebasing, topology guardrails, `ord undo`, `ord verify`, and
//! colocated Git sync.

use std::fs;
use std::process::Output;

use pqvcs_cli::keys::device_signer;
use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, EntryKind, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_keystore::KeyStore;

use crate::common::Sor;
use crate::git_common::{git, init_git, isolate_git};

fn ok(out: Output) -> Output {
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

fn stdout(out: &Output) -> String {
    String::from_utf8(out.stdout.clone()).unwrap()
}

fn stderr(out: &Output) -> String {
    String::from_utf8(out.stderr.clone()).unwrap()
}

fn write(sor: &Sor, path: &str, bytes: &[u8]) {
    let path = sor.work().join(path);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, bytes).unwrap();
}

fn run_git_ord(sor: &Sor, args: &[&str]) -> Output {
    let mut command = sor.command(args);
    isolate_git(&mut command, sor);
    command.output().unwrap()
}

fn inspect<T>(sor: &Sor, f: impl FnOnce(&Repo, &OpIndex) -> T) -> T {
    let repo = Repo::open(&sor.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open(&repo).unwrap();
    f(&repo, &idx)
}

fn get<T: Canonical>(repo: &Repo, id: &ObjectId) -> T {
    T::decode(&repo.store().get(id).unwrap()).unwrap()
}

fn current_view(repo: &Repo, idx: &OpIndex) -> View {
    get(repo, idx.current_view().unwrap())
}

fn tree_entry(
    repo: &Repo,
    root: &ObjectId,
    path: &str,
) -> Option<pqvcs_kernel::history::TreeEntry> {
    let mut tree = root.clone();
    let mut parts = path.split('/');
    let mut part = parts.next().unwrap();
    loop {
        let decoded: Tree = get(repo, &tree);
        let entry = decoded.get(part.as_bytes())?.clone();
        if let Some(next) = parts.next() {
            if entry.kind != EntryKind::Directory {
                return None;
            }
            tree = entry.target;
            part = next;
        } else {
            return Some(entry);
        }
    }
}

#[test]
fn squash_folds_working_copy_into_parent_preserves_change_id_and_undoes() {
    let sor = Sor::new("squash-full");
    ok(sor.run(["init", "--no-git"]));
    write(&sor, "a.txt", b"v1");
    ok(sor.run(["save", "-m", "initial"]));

    let (old_parent_id, old_parent_change_id) = inspect(&sor, |repo, idx| {
        let view = current_view(repo, idx);
        let wc: Change = get(repo, &view.working_copy);
        let p_id = wc.parents[0].clone();
        let p: Change = get(repo, &p_id);
        (p_id, p.id)
    });

    write(&sor, "a.txt", b"v2");
    write(&sor, "b.txt", b"added");
    let out = ok(sor.run(["squash"]));
    assert!(
        stdout(&out).contains(&format!("squashed into {}", old_parent_change_id.render())),
        "{}",
        stdout(&out)
    );

    inspect(&sor, |repo, idx| {
        let view = current_view(repo, idx);
        let wc: Change = get(repo, &view.working_copy);
        let new_parent_id = wc.parents[0].clone();
        let new_parent: Change = get(repo, &new_parent_id);

        assert_eq!(new_parent.id, old_parent_change_id);
        assert_eq!(new_parent.predecessors, vec![old_parent_id.clone()]);
        assert_eq!(new_parent.description, b"initial");
        assert_eq!(view.branch(b"main"), Some(&new_parent_id));
        assert_eq!(wc.tree, new_parent.tree);
        assert!(tree_entry(repo, &new_parent.tree, "b.txt").is_some());
        assert_eq!(idx.ops().last().unwrap().op_type, op_type::SQUASH);
    });

    let ops_log = stdout(&ok(sor.run(["log", "--ops"])));
    assert!(ops_log.contains("squash"), "{ops_log}");
    ok(sor.run(["verify"]));

    // Undo restores previous parent and dirty working copy.
    ok(sor.run(["undo"]));
    inspect(&sor, |repo, idx| {
        let view = current_view(repo, idx);
        assert_eq!(view.branch(b"main"), Some(&old_parent_id));
        let wc: Change = get(repo, &view.working_copy);
        assert_eq!(wc.parents, vec![old_parent_id.clone()]);
    });
    assert_eq!(fs::read(sor.work().join("a.txt")).unwrap(), b"v2");
    assert_eq!(fs::read(sor.work().join("b.txt")).unwrap(), b"added");
    ok(sor.run(["verify"]));
}

#[test]
fn squash_path_scoped_moves_selected_paths_and_leaves_remaining_in_working_copy() {
    let sor = Sor::new("squash-path-scoped");
    ok(sor.run(["init", "--no-git"]));
    write(&sor, "path/a.txt", b"a1");
    write(&sor, "path/b.txt", b"b1");
    ok(sor.run(["save", "-m", "base"]));

    write(&sor, "path/a.txt", b"a2");
    write(&sor, "path/b.txt", b"b2");
    ok(sor.run(["squash", "path/a.txt"]));

    inspect(&sor, |repo, idx| {
        let view = current_view(repo, idx);
        let wc: Change = get(repo, &view.working_copy);
        let parent: Change = get(repo, &wc.parents[0]);
        assert_ne!(wc.tree, parent.tree);
        assert_eq!(
            tree_entry(repo, &wc.tree, "path/a.txt"),
            tree_entry(repo, &parent.tree, "path/a.txt")
        );
        assert_ne!(
            tree_entry(repo, &wc.tree, "path/b.txt"),
            tree_entry(repo, &parent.tree, "path/b.txt")
        );
    });

    let status = stdout(&ok(sor.run(["status"])));
    assert!(status.contains("path/b.txt"), "{status}");
    assert!(!status.contains("path/a.txt"), "{status}");
    ok(sor.run(["verify"]));
}

#[test]
fn squash_combines_descriptions_rebases_linear_descendants_and_supports_message_override() {
    let sor = Sor::new("squash-rebase-desc");
    ok(sor.run(["init", "--no-git"]));
    write(&sor, "a.txt", b"1");
    ok(sor.run(["save", "-m", "first"]));
    write(&sor, "b.txt", b"2");
    ok(sor.run(["save", "-m", "second"]));
    write(&sor, "c.txt", b"3");

    // Squash @- ("second") into @-- ("first"), rebasing @ (with c.txt).
    ok(sor.run(["squash", "--from", "@-", "--into", "@--"]));
    inspect(&sor, |repo, idx| {
        let view = current_view(repo, idx);
        let wc: Change = get(repo, &view.working_copy);
        let parent: Change = get(repo, &wc.parents[0]);
        assert_eq!(parent.description, b"first\n\nsecond");
        assert!(parent.parents.is_empty());
        assert!(tree_entry(repo, &parent.tree, "a.txt").is_some());
        assert!(tree_entry(repo, &parent.tree, "b.txt").is_some());
        assert!(tree_entry(repo, &parent.tree, "c.txt").is_none());
        assert!(tree_entry(repo, &wc.tree, "c.txt").is_some());
        assert_eq!(view.branch(b"main"), Some(&wc.parents[0]));
    });
    ok(sor.run(["verify"]));

    // Override description with -m.
    ok(sor.run(["squash", "-m", "combined all"]));
    inspect(&sor, |repo, idx| {
        let view = current_view(repo, idx);
        let wc: Change = get(repo, &view.working_copy);
        let parent: Change = get(repo, &wc.parents[0]);
        assert_eq!(parent.description, b"combined all");
        assert!(tree_entry(repo, &parent.tree, "c.txt").is_some());
    });
    ok(sor.run(["verify"]));
}

#[test]
fn abandon_discards_working_copy_and_checks_out_parent_with_undo() {
    let sor = Sor::new("abandon-wc");
    ok(sor.run(["init", "--no-git"]));
    write(&sor, "a.txt", b"committed");
    ok(sor.run(["save", "-m", "commit 1"]));

    write(&sor, "a.txt", b"unwanted-edit");
    write(&sor, "extra.txt", b"unwanted-file");
    let wc_change_id = inspect(&sor, |repo, idx| {
        let view = current_view(repo, idx);
        get::<Change>(repo, &view.working_copy).id
    });

    let out = ok(sor.run(["abandon"]));
    assert!(
        stdout(&out).contains(&format!("abandoned {}", wc_change_id.render())),
        "{}",
        stdout(&out)
    );
    assert_eq!(fs::read(sor.work().join("a.txt")).unwrap(), b"committed");
    assert!(!sor.work().join("extra.txt").exists());

    let ops_log = stdout(&ok(sor.run(["log", "--ops"])));
    assert!(ops_log.contains("abandon"), "{ops_log}");
    ok(sor.run(["verify"]));

    // Undo restores the abandoned working-copy files.
    ok(sor.run(["undo"]));
    assert_eq!(
        fs::read(sor.work().join("a.txt")).unwrap(),
        b"unwanted-edit"
    );
    assert_eq!(
        fs::read(sor.work().join("extra.txt")).unwrap(),
        b"unwanted-file"
    );
    ok(sor.run(["verify"]));
}

#[test]
fn abandon_parent_reparents_working_copy_and_moves_branch() {
    let sor = Sor::new("abandon-parent");
    ok(sor.run(["init", "--no-git"]));
    write(&sor, "a.txt", b"1");
    ok(sor.run(["save", "-m", "first"]));
    let first_rev = inspect(&sor, |repo, idx| {
        current_view(repo, idx).branch(b"main").unwrap().clone()
    });

    write(&sor, "b.txt", b"2");
    ok(sor.run(["save", "-m", "second"]));
    write(&sor, "c.txt", b"3");

    ok(sor.run(["abandon", "@-"]));
    inspect(&sor, |repo, idx| {
        let view = current_view(repo, idx);
        let wc: Change = get(repo, &view.working_copy);
        assert_eq!(wc.parents, vec![first_rev.clone()]);
        assert_eq!(view.branch(b"main"), Some(&first_rev));
        assert!(tree_entry(repo, &wc.tree, "c.txt").is_some());
    });
    ok(sor.run(["verify"]));

    // Abandoning the root commit removes main and leaves @ rootless.
    ok(sor.run(["abandon", "@-"]));
    inspect(&sor, |repo, idx| {
        let view = current_view(repo, idx);
        let wc: Change = get(repo, &view.working_copy);
        assert!(wc.parents.is_empty());
        assert_eq!(view.branch(b"main"), None);
    });
    ok(sor.run(["verify"]));

    // Undo twice restores both abandoned revisions.
    ok(sor.run(["undo"]));
    ok(sor.run(["undo"]));
    inspect(&sor, |repo, idx| {
        let view = current_view(repo, idx);
        let wc: Change = get(repo, &view.working_copy);
        let parent: Change = get(repo, &wc.parents[0]);
        assert_eq!(parent.description, b"second");
    });
    ok(sor.run(["verify"]));
}

#[test]
fn squash_and_abandon_reject_merge_commits_and_non_linear_branches() {
    let sor = Sor::new("rewrite-guardrails");
    ok(sor.run(["init", "--no-git"]));
    write(&sor, "a.txt", b"1");
    ok(sor.run(["save", "-m", "base"]));
    let base_rev = inspect(&sor, |repo, idx| {
        current_view(repo, idx).branch(b"main").unwrap().clone()
    });
    write(&sor, "b.txt", b"2");
    ok(sor.run(["save", "-m", "tip"]));

    // Create a second branch diverging from `base_rev`.
    {
        let repo = Repo::open(&sor.work(), LockMode::Write).unwrap();
        let (mut idx, _) = OpIndex::open(&repo).unwrap();
        let key_store = KeyStore::file(sor.key_dir());
        let signer = device_signer(&repo, &key_store, &mut Vec::new()).unwrap();
        let view = current_view(&repo, &idx);
        let base_change: Change = get(&repo, &base_rev);
        let side = Change {
            id: ChangeId::random().unwrap(),
            parents: vec![base_rev.clone()],
            predecessors: Vec::new(),
            tree: base_change.tree,
            description: b"side".to_vec(),
            time: SystemClock.now(),
        };
        let side_rev = repo.store().put(&side.encode().unwrap()).unwrap();
        let mut branches = view.branches().to_vec();
        branches.push((b"side".to_vec(), side_rev.clone()));
        let next_view = View::new(view.working_copy.clone(), branches).unwrap();
        record(
            &repo,
            &mut idx,
            &signer,
            op_type::RESTORE,
            &next_view,
            std::slice::from_ref(&side_rev),
            None,
        )
        .unwrap();
    }

    // Rewriting `base_rev` (@--) must be refused because `side` descends from it.
    let err_abandon = sor.run(["abandon", "@--"]);
    assert_eq!(err_abandon.status.code(), Some(1));
    assert!(
        stderr(&err_abandon).contains("another branch"),
        "{}",
        stderr(&err_abandon)
    );
    let err_squash = sor.run(["squash", "--from", "@-", "--into", "@--"]);
    assert_eq!(err_squash.status.code(), Some(1));
    assert!(
        stderr(&err_squash).contains("another branch"),
        "{}",
        stderr(&err_squash)
    );

    // Replace @ with a merge commit (two parents) and verify both squash and abandon refuse it.
    {
        let repo = Repo::open(&sor.work(), LockMode::Write).unwrap();
        let (mut idx, _) = OpIndex::open(&repo).unwrap();
        let key_store = KeyStore::file(sor.key_dir());
        let signer = device_signer(&repo, &key_store, &mut Vec::new()).unwrap();
        let view = current_view(&repo, &idx);
        let side_rev = view.branch(b"side").unwrap().clone();
        let main_rev = view.branch(b"main").unwrap().clone();
        let wc: Change = get(&repo, &view.working_copy);
        let merge_wc = Change {
            id: wc.id,
            parents: vec![main_rev, side_rev],
            predecessors: vec![view.working_copy.clone()],
            tree: wc.tree,
            description: Vec::new(),
            time: SystemClock.now(),
        };
        let merge_rev = repo.store().put(&merge_wc.encode().unwrap()).unwrap();
        let next_view = View::new(merge_rev.clone(), view.branches().to_vec()).unwrap();
        record(
            &repo,
            &mut idx,
            &signer,
            op_type::RESTORE,
            &next_view,
            std::slice::from_ref(&merge_rev),
            None,
        )
        .unwrap();
    }

    let merge_abandon = sor.run(["abandon"]);
    assert_eq!(merge_abandon.status.code(), Some(1));
    assert!(
        stderr(&merge_abandon).contains("merge commit"),
        "{}",
        stderr(&merge_abandon)
    );
    let merge_squash = sor.run(["squash"]);
    assert_eq!(merge_squash.status.code(), Some(1));
    assert!(
        stderr(&merge_squash).contains("merge commit"),
        "{}",
        stderr(&merge_squash)
    );
}

#[test]
fn colocated_git_syncs_path_scoped_save_squash_abandon_and_undo() {
    let sor = Sor::new("colocated-save-squash-abandon");
    init_git(&sor, "false");
    ok(run_git_ord(&sor, &["init", "--git"]));

    // Path-scoped save in colocated Git.
    write(&sor, "a.txt", b"a1");
    write(&sor, "b.txt", b"b1");
    ok(run_git_ord(&sor, &["save", "-m", "part 1", "a.txt"]));
    let git_main_1 = stdout(&ok(git(&sor, ["rev-parse", "refs/heads/main"])));
    let git_tree_1 = stdout(&ok(git(&sor, ["ls-tree", "--name-only", "HEAD"])));
    assert!(git_tree_1.contains("a.txt"), "{git_tree_1}");
    assert!(!git_tree_1.contains("b.txt"), "{git_tree_1}");
    ok(run_git_ord(&sor, &["verify"]));

    // Squash remaining b.txt into @- and confirm Git main advances to rewritten commit.
    ok(run_git_ord(&sor, &["squash"]));
    let git_main_2 = stdout(&ok(git(&sor, ["rev-parse", "refs/heads/main"])));
    assert_ne!(git_main_1, git_main_2);
    let git_tree_2 = stdout(&ok(git(&sor, ["ls-tree", "--name-only", "HEAD"])));
    assert!(git_tree_2.contains("a.txt"), "{git_tree_2}");
    assert!(git_tree_2.contains("b.txt"), "{git_tree_2}");
    ok(run_git_ord(&sor, &["verify"]));

    // Save a second commit, then abandon @- and confirm Git main moves back.
    write(&sor, "c.txt", b"c1");
    ok(run_git_ord(&sor, &["save", "-m", "commit 2"]));
    let git_main_3 = stdout(&ok(git(&sor, ["rev-parse", "refs/heads/main"])));
    assert_ne!(git_main_2, git_main_3);

    // Simulate Git merge in progress: abandon and squash refuse without --force.
    fs::write(
        sor.work().join(".git/MERGE_HEAD"),
        b"0000000000000000000000000000000000000000\n",
    )
    .unwrap();
    let refused = run_git_ord(&sor, &["abandon", "@-"]);
    assert_eq!(refused.status.code(), Some(1));
    assert!(stderr(&refused).contains("--force"), "{}", stderr(&refused));
    let refused_sq = run_git_ord(&sor, &["squash"]);
    assert_eq!(refused_sq.status.code(), Some(1));
    assert!(
        stderr(&refused_sq).contains("--force"),
        "{}",
        stderr(&refused_sq)
    );
    fs::remove_file(sor.work().join(".git/MERGE_HEAD")).unwrap();

    ok(run_git_ord(&sor, &["abandon", "@-"]));
    let git_main_after_abandon = stdout(&ok(git(&sor, ["rev-parse", "refs/heads/main"])));
    assert_eq!(git_main_after_abandon, git_main_2);
    ok(run_git_ord(&sor, &["verify"]));

    // Undo restores Git main to commit 2.
    ok(run_git_ord(&sor, &["undo"]));
    let git_main_after_undo = stdout(&ok(git(&sor, ["rev-parse", "refs/heads/main"])));
    assert_eq!(git_main_after_undo, git_main_3);
    ok(run_git_ord(&sor, &["verify"]));
}

#[test]
fn squash_handles_non_adjacent_disjoint_rebase_and_rejects_conflicts_or_noop() {
    let sor = Sor::new("squash-non-adjacent");
    ok(sor.run(["init", "--no-git"]));
    write(&sor, "a.txt", b"a1");
    write(&sor, "b.txt", b"b1");
    ok(sor.run(["save", "-m", "base"]));

    // Intermediate commit modifies b.txt only.
    write(&sor, "b.txt", b"b2");
    ok(sor.run(["save", "-m", "mid"]));

    // Empty @ cannot be squashed without -m.
    let noop = sor.run(["squash"]);
    assert_eq!(noop.status.code(), Some(1));
    assert!(
        stderr(&noop).contains("nothing to squash"),
        "{}",
        stderr(&noop)
    );

    // Self-squash is rejected.
    let self_sq = sor.run(["squash", "--from", "@-", "--into", "@-"]);
    assert_eq!(self_sq.status.code(), Some(1));
    assert!(
        stderr(&self_sq).contains("into itself"),
        "{}",
        stderr(&self_sq)
    );

    // Modify a.txt in @ and squash non-adjacently into @-- (disjoint from mid's b.txt).
    write(&sor, "a.txt", b"a2");
    ok(sor.run(["squash", "--from", "@", "--into", "@--"]));
    inspect(&sor, |repo, idx| {
        let view = current_view(repo, idx);
        let wc: Change = get(repo, &view.working_copy);
        let mid: Change = get(repo, &wc.parents[0]);
        let base: Change = get(repo, &mid.parents[0]);
        assert_eq!(wc.tree, mid.tree);
        assert_eq!(
            tree_entry(repo, &base.tree, "a.txt"),
            tree_entry(repo, &mid.tree, "a.txt")
        );
        assert_ne!(
            tree_entry(repo, &base.tree, "b.txt"),
            tree_entry(repo, &mid.tree, "b.txt")
        );
    });
    ok(sor.run(["verify"]));

    // Conflicting non-adjacent squash (modifying b.txt across mid which modified b.txt) is refused.
    write(&sor, "b.txt", b"b3");
    let conflict = sor.run(["squash", "--from", "@", "--into", "@--"]);
    assert_eq!(conflict.status.code(), Some(1));
    assert!(
        stderr(&conflict).contains("conflicting intermediate"),
        "{}",
        stderr(&conflict)
    );
}
