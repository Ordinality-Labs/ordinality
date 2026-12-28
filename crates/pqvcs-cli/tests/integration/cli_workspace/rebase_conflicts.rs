//! Multi-workspace integration tests for three-way conflict detection during
//! oplog view rebasing.

use std::fs;
use std::path::Path;

use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli::CliError;
use pqvcs_cli_core::keys::Signer;
use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{GitSyncRecord, HeadState, ObjectFormat};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use super::{ord_in, OrdHarness};
use pqvcs_cli_test_support::git::{ok, ord_command};

fn load_current_view(repo: &Repo, idx: &OpIndex) -> View {
    let view_id = idx.current_view().unwrap();
    View::decode(&repo.store().get(view_id).unwrap()).unwrap()
}

fn head_parent_rev(repo: &Repo, view: &View) -> ObjectId {
    let wc = Change::decode(&repo.store().get(&view.working_copy).unwrap()).unwrap();
    wc.parents.first().unwrap().clone()
}

fn store_dummy_revision(repo: &Repo, parent: &ObjectId, desc: &[u8]) -> ObjectId {
    let store = repo.store();
    let tree = store.put(&Tree::empty().encode().unwrap()).unwrap();
    let change = Change {
        id: ChangeId::random().unwrap(),
        parents: vec![parent.clone()],
        predecessors: vec![],
        tree,
        description: desc.to_vec(),
        time: 0,
    };
    store.put(&change.encode().unwrap()).unwrap()
}

fn setup_two_workspaces(name: &str) -> (OrdHarness, std::path::PathBuf, ObjectId, ObjectId) {
    let ord = OrdHarness::new(name);
    ok(ord_command(&ord, &["init", "--no-git"]));

    fs::write(ord.work().join("file.txt"), b"v1\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "commit 1"]));
    let rev1 = {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
        let v = load_current_view(&repo, &idx);
        head_parent_rev(&repo, &v)
    };

    fs::write(ord.work().join("file.txt"), b"v2\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "commit 2"]));
    let rev2 = {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
        let v = load_current_view(&repo, &idx);
        head_parent_rev(&repo, &v)
    };

    let ws2 = ord.work().parent().unwrap().join(format!("{name}-ws2"));
    ok(ord_command(
        &ord,
        &["workspace", "add", ws2.to_str().unwrap(), "--name", "ws2"],
    ));

    (ord, ws2, rev1, rev2)
}

fn open_ws_writer(dir: &Path) -> (Repo, OpIndex, Signer) {
    let repo = Repo::open(dir, LockMode::Write).unwrap();
    let (idx, _) = OpIndex::open(&repo).unwrap();
    let signer = Signer::Device(KeyPair::generate(Profile::Default).unwrap());
    (repo, idx, signer)
}

#[test]
fn concurrent_branch_conflicts_reject_and_preserve_first_writer() {
    let (ord, ws2, rev1, rev2) = setup_two_workspaces("ws-branch-conflicts");
    let rev1_hex = hex::encode(&rev1.digest()[..8]);
    let rev2_hex = hex::encode(&rev2.digest()[..8]);

    // Seed branches for update-update, modify-delete, and delete-modify cases.
    ok(ord_command(
        &ord,
        &["branch", "set", "shared-upd", "-r", &rev1_hex],
    ));
    ok(ord_command(
        &ord,
        &["branch", "set", "shared-md", "-r", &rev1_hex],
    ));
    ok(ord_command(
        &ord,
        &["branch", "set", "shared-dm", "-r", &rev1_hex],
    ));

    // 1. Add-add conflict on `shared-add`.
    {
        let (ws2_repo, mut ws2_idx, signer) = open_ws_writer(&ws2);
        let stale_view = load_current_view(&ws2_repo, &ws2_idx);
        let mut branches = stale_view.branches().to_vec();
        branches.push((b"shared-add".to_vec(), rev2.clone()));
        let proposed = stale_view.with_branches(branches).unwrap();

        ok(ord_command(
            &ord,
            &["branch", "set", "shared-add", "-r", &rev1_hex],
        ));

        let err = record(
            &ws2_repo,
            &mut ws2_idx,
            &signer,
            op_type::BRANCH,
            &proposed,
            &[],
            None,
        )
        .unwrap_err();
        assert!(
            matches!(
                &err,
                CliError::ConcurrentViewConflict {
                    category: "branch",
                    name,
                    ..
                } if name.as_slice() == b"shared-add"
            ),
            "expected branch add-add conflict, got {err:?}"
        );
    }

    // 2. Update-update conflict on `shared-upd`.
    {
        let (ws2_repo, mut ws2_idx, signer) = open_ws_writer(&ws2);
        let stale_view = load_current_view(&ws2_repo, &ws2_idx);
        let rev3 = store_dummy_revision(&ws2_repo, &rev2, b"ws2 target");
        let mut branches = stale_view.branches().to_vec();
        branches.retain(|(k, _)| k.as_slice() != b"shared-upd");
        branches.push((b"shared-upd".to_vec(), rev3));
        let proposed = stale_view.with_branches(branches).unwrap();

        ok(ord_command(
            &ord,
            &["branch", "set", "--force", "shared-upd", "-r", &rev2_hex],
        ));

        let err = record(
            &ws2_repo,
            &mut ws2_idx,
            &signer,
            op_type::BRANCH,
            &proposed,
            &[],
            None,
        )
        .unwrap_err();
        assert!(
            matches!(
                &err,
                CliError::ConcurrentViewConflict {
                    category: "branch",
                    name,
                    ..
                } if name.as_slice() == b"shared-upd"
            ),
            "expected branch update-update conflict, got {err:?}"
        );
    }

    // 3. Modify-delete conflict on `shared-md` (ws1 deletes, ws2 updates).
    {
        let (ws2_repo, mut ws2_idx, signer) = open_ws_writer(&ws2);
        let stale_view = load_current_view(&ws2_repo, &ws2_idx);
        let mut branches = stale_view.branches().to_vec();
        branches.retain(|(k, _)| k.as_slice() != b"shared-md");
        branches.push((b"shared-md".to_vec(), rev2.clone()));
        let proposed = stale_view.with_branches(branches).unwrap();

        ok(ord_command(&ord, &["branch", "delete", "shared-md"]));

        let err = record(
            &ws2_repo,
            &mut ws2_idx,
            &signer,
            op_type::BRANCH,
            &proposed,
            &[],
            None,
        )
        .unwrap_err();
        assert!(
            matches!(
                &err,
                CliError::ConcurrentViewConflict {
                    category: "branch",
                    name,
                    ..
                } if name.as_slice() == b"shared-md"
            ),
            "expected branch modify-delete conflict, got {err:?}"
        );
    }

    // 4. Delete-modify conflict on `shared-dm` (ws1 updates, ws2 deletes).
    {
        let (ws2_repo, mut ws2_idx, signer) = open_ws_writer(&ws2);
        let stale_view = load_current_view(&ws2_repo, &ws2_idx);
        let mut branches = stale_view.branches().to_vec();
        branches.retain(|(k, _)| k.as_slice() != b"shared-dm");
        let proposed = stale_view.with_branches(branches).unwrap();

        ok(ord_command(
            &ord,
            &["branch", "set", "--force", "shared-dm", "-r", &rev2_hex],
        ));

        let err = record(
            &ws2_repo,
            &mut ws2_idx,
            &signer,
            op_type::BRANCH,
            &proposed,
            &[],
            None,
        )
        .unwrap_err();
        assert!(
            matches!(
                &err,
                CliError::ConcurrentViewConflict {
                    category: "branch",
                    name,
                    ..
                } if name.as_slice() == b"shared-dm"
            ),
            "expected branch delete-modify conflict, got {err:?}"
        );
    }

    // 5. Prefix conflict (`foo` vs `foo/bar`).
    {
        let (ws2_repo, mut ws2_idx, signer) = open_ws_writer(&ws2);
        let stale_view = load_current_view(&ws2_repo, &ws2_idx);
        let mut branches = stale_view.branches().to_vec();
        branches.push((b"foo/bar".to_vec(), rev2.clone()));
        let proposed = stale_view.with_branches(branches).unwrap();

        ok(ord_command(
            &ord,
            &["branch", "set", "foo", "-r", &rev1_hex],
        ));

        let err = record(
            &ws2_repo,
            &mut ws2_idx,
            &signer,
            op_type::BRANCH,
            &proposed,
            &[],
            None,
        )
        .unwrap_err();
        assert!(
            matches!(
                &err,
                CliError::ConcurrentViewConflict {
                    category: "branch",
                    name,
                    ..
                } if name.as_slice() == b"foo/bar"
            ),
            "expected branch prefix conflict, got {err:?}"
        );
    }

    // First writer's state is intact and offline verification passes.
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    let final_view = load_current_view(&repo, &idx);
    assert_eq!(final_view.branch(b"shared-add"), Some(&rev1));
    assert_eq!(final_view.branch(b"shared-upd"), Some(&rev2));
    assert_eq!(final_view.branch(b"shared-md"), None);
    assert_eq!(final_view.branch(b"shared-dm"), Some(&rev2));
    assert_eq!(final_view.branch(b"foo"), Some(&rev1));
    assert_eq!(final_view.branch(b"foo/bar"), None);
    ok(ord_command(&ord, &["verify"]));
}

#[test]
fn concurrent_tag_workspace_and_working_copy_conflicts_reject() {
    let (ord, ws2, rev1, rev2) = setup_two_workspaces("ws-tag-wc-conflicts");
    let rev1_hex = hex::encode(&rev1.digest()[..8]);

    // Tag prefix conflict (`v1` in ws1, `v1/rc1` in ws2).
    {
        let (ws2_repo, mut ws2_idx, signer) = open_ws_writer(&ws2);
        let stale_view = load_current_view(&ws2_repo, &ws2_idx);
        let mut tags = stale_view.tags().to_vec();
        tags.push((b"v1/rc1".to_vec(), rev2.clone()));
        let proposed = View::new_with_workspaces(
            stale_view.working_copy.clone(),
            stale_view.branches().to_vec(),
            tags,
            stale_view.workspaces().to_vec(),
        )
        .unwrap();

        ok(ord_command(&ord, &["tag", "set", "v1", "-r", &rev1_hex]));

        let err = record(
            &ws2_repo,
            &mut ws2_idx,
            &signer,
            op_type::TAG,
            &proposed,
            &[],
            None,
        )
        .unwrap_err();
        assert!(matches!(
            &err,
            CliError::ConcurrentViewConflict {
                category: "tag",
                name,
                ..
            } if name.as_slice() == b"v1/rc1"
        ));
    }

    // Working-copy update-update conflict.
    {
        let (ws2_repo, mut ws2_idx, signer) = open_ws_writer(&ws2);
        let stale_view = load_current_view(&ws2_repo, &ws2_idx);
        let alt_wc = store_dummy_revision(&ws2_repo, &rev2, b"alt wc");
        let proposed = View::new_with_workspaces(
            alt_wc.clone(),
            stale_view.branches().to_vec(),
            stale_view.tags().to_vec(),
            stale_view.workspaces().to_vec(),
        )
        .unwrap();

        // Advance default workspace's working copy concurrently.
        fs::write(ord.work().join("file.txt"), b"v3\n").unwrap();
        ok(ord_command(&ord, &["save", "-m", "commit 3"]));

        let err = record(
            &ws2_repo,
            &mut ws2_idx,
            &signer,
            op_type::SNAPSHOT,
            &proposed,
            std::slice::from_ref(&alt_wc),
            None,
        )
        .unwrap_err();
        assert!(matches!(
            &err,
            CliError::ConcurrentViewConflict {
                category: "working copy",
                name,
                ..
            } if name.as_slice() == b"default"
        ));
    }

    // Workspace entry update-update conflict on `ws2`.
    {
        let (ws1_repo, mut ws1_idx, signer) = open_ws_writer(&ord.work());
        let stale_view = load_current_view(&ws1_repo, &ws1_idx);
        let alt_ws2_rev = store_dummy_revision(&ws1_repo, &rev2, b"alt ws2");
        let mut workspaces = stale_view.workspaces().to_vec();
        workspaces.retain(|(k, _)| k.as_slice() != b"ws2");
        workspaces.push((b"ws2".to_vec(), alt_ws2_rev.clone()));
        let proposed = View::new_with_workspaces(
            stale_view.working_copy.clone(),
            stale_view.branches().to_vec(),
            stale_view.tags().to_vec(),
            workspaces,
        )
        .unwrap();

        // Concurrently mutate ws2's working copy via a real save in ws2.
        fs::write(ws2.join("ws2_edit.txt"), b"concurrent\n").unwrap();
        ok(ord_in(&ord, &ws2, &["save", "-m", "ws2 concurrent save"]));

        let err = record(
            &ws1_repo,
            &mut ws1_idx,
            &signer,
            op_type::SNAPSHOT,
            &proposed,
            std::slice::from_ref(&alt_ws2_rev),
            None,
        )
        .unwrap_err();
        assert!(matches!(
            &err,
            CliError::ConcurrentViewConflict {
                category: "workspace",
                name,
                ..
            } if name.as_slice() == b"ws2"
        ));
    }

    ok(ord_command(&ord, &["verify"]));
}

#[test]
fn concurrent_undo_and_git_import_reject_when_view_changes() {
    let (ord, ws2, rev1, _rev2) = setup_two_workspaces("ws-whole-view-conflicts");
    let rev1_hex = hex::encode(&rev1.digest()[..8]);

    // 1. Concurrent UNDO aborts when another workspace mutates a branch.
    {
        let (ws2_repo, mut ws2_idx, signer) = open_ws_writer(&ws2);
        let target = ws2_idx.undo_target().unwrap().clone();
        let target_input_view_id = target.input_view.clone().unwrap();
        let undo_view =
            View::decode(&ws2_repo.store().get(&target_input_view_id).unwrap()).unwrap();

        ok(ord_command(
            &ord,
            &["branch", "set", "concurrent-b", "-r", &rev1_hex],
        ));

        let err = record(
            &ws2_repo,
            &mut ws2_idx,
            &signer,
            op_type::UNDO,
            &undo_view,
            &[],
            Some(&target.op_id),
        )
        .unwrap_err();
        assert!(matches!(
            &err,
            CliError::ConcurrentViewConflict {
                category: "view",
                name,
                ..
            } if name.as_slice() == b"undo"
        ));
    }

    // 2. Concurrent GIT_IMPORT aborts when another workspace mutates a tag.
    {
        let (ws2_repo, mut ws2_idx, signer) = open_ws_writer(&ws2);
        let stale_view = load_current_view(&ws2_repo, &ws2_idx);
        let sync = GitSyncRecord::new(
            ObjectFormat::Sha1,
            HeadState::Unborn(b"refs/heads/main".to_vec()),
            vec![],
            vec![],
            vec![],
        )
        .unwrap();
        let sync_id = ws2_repo.store().put(&sync.encode().unwrap()).unwrap();

        ok(ord_command(
            &ord,
            &["tag", "set", "concurrent-t", "-r", &rev1_hex],
        ));

        let err = record(
            &ws2_repo,
            &mut ws2_idx,
            &signer,
            op_type::GIT_IMPORT,
            &stale_view,
            std::slice::from_ref(&sync_id),
            None,
        )
        .unwrap_err();
        assert!(matches!(
            &err,
            CliError::ConcurrentViewConflict {
                category: "view",
                name,
                ..
            } if name.as_slice() == b"git import"
        ));
    }

    // Both concurrent mutations remain intact and verification passes.
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    let final_view = load_current_view(&repo, &idx);
    assert_eq!(final_view.branch(b"concurrent-b"), Some(&rev1));
    assert_eq!(final_view.tag(b"concurrent-t"), Some(&rev1));
    ok(ord_command(&ord, &["verify"]));
}

#[test]
fn disjoint_multi_workspace_save_branch_and_tag_rebase_cleanly() {
    let (ord, ws2, rev1, rev2) = setup_two_workspaces("ws-disjoint-rebase");
    let rev1_hex = hex::encode(&rev1.digest()[..8]);

    // ws2 opens at the shared base view, plans a disjoint branch `feat-b`, tag `v1-b`,
    // and ws2 working-copy update while ws1 saves, creates `feat-a`, and creates `v1-a`.
    let (ws2_repo, mut ws2_idx, signer) = open_ws_writer(&ws2);
    let stale_view = load_current_view(&ws2_repo, &ws2_idx);
    let ws2_new_rev = store_dummy_revision(&ws2_repo, &rev2, b"ws2 disjoint snapshot");
    let mut branches = stale_view.branches().to_vec();
    branches.push((b"feat-b".to_vec(), rev2.clone()));
    let mut tags = stale_view.tags().to_vec();
    tags.push((b"v1-b".to_vec(), rev2.clone()));
    let mut workspaces = stale_view.workspaces().to_vec();
    workspaces.retain(|(k, _)| k.as_slice() != b"ws2");
    workspaces.push((b"ws2".to_vec(), ws2_new_rev.clone()));
    let proposed =
        View::new_with_workspaces(stale_view.working_copy.clone(), branches, tags, workspaces)
            .unwrap();

    // Workspace 1 performs disjoint save, branch, and tag operations.
    fs::write(ord.work().join("ws1_only.txt"), b"from ws1\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "ws1 disjoint save"]));
    ok(ord_command(
        &ord,
        &["branch", "set", "feat-a", "-r", &rev1_hex],
    ));
    ok(ord_command(&ord, &["tag", "set", "v1-a", "-r", &rev1_hex]));

    // Workspace 2 rebases its disjoint delta onto the latest view cleanly.
    record(
        &ws2_repo,
        &mut ws2_idx,
        &signer,
        op_type::SNAPSHOT,
        &proposed,
        std::slice::from_ref(&ws2_new_rev),
        None,
    )
    .unwrap();

    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    let final_view = load_current_view(&repo, &idx);
    assert_eq!(final_view.branch(b"feat-a"), Some(&rev1));
    assert_eq!(final_view.branch(b"feat-b"), Some(&rev2));
    assert_eq!(final_view.tag(b"v1-a"), Some(&rev1));
    assert_eq!(final_view.tag(b"v1-b"), Some(&rev2));
    assert_eq!(final_view.workspace(b"ws2"), Some(&ws2_new_rev));
    assert_ne!(final_view.working_copy, stale_view.working_copy);
    ok(ord_command(&ord, &["verify"]));
}
