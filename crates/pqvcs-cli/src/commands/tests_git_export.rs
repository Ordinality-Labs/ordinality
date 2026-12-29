use pqvcs_cli_git::BridgeContextGitExt;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_keystore::KeyStore;

use std::fs;

use super::{finish_with_context, load_object, prepare, prepare_for_status};

#[test]
fn clean_status_after_git_export_skips_full_mapping_read_and_git_import_still_exports() {
    use pqvcs_kernel::clock::{Clock, SystemClock};

    let mut f = crate::ops::test_support::fixture();
    crate::ops::test_support::init(&mut f);
    let git_status = std::process::Command::new("git")
        .args(["init", "-q", "-b", "main"])
        .current_dir(f.repo.root())
        .status()
        .expect("git init");
    assert!(git_status.success());
    for (k, v) in [
        ("user.name", "Test User"),
        ("user.email", "test@example.com"),
    ] {
        let st = std::process::Command::new("git")
            .args(["config", k, v])
            .current_dir(f.repo.root())
            .status()
            .unwrap();
        assert!(st.success());
    }
    let git_dir = f.repo.dir().join("git");
    fs::create_dir_all(&git_dir).unwrap();
    fs::write(
        git_dir.join("config"),
        b"format = 1\nobject_format = sha1\n",
    )
    .unwrap();

    fs::write(f.repo.root().join("a.txt"), b"hello\n").unwrap();
    let key_dir = crate::ops::test_support::TestDir::new();
    let key_store = KeyStore::file(key_dir.0.clone());
    let verified = crate::keys::ensure_key_store_outside_repo(f.repo.root(), &key_store).unwrap();

    // Initial save + export so the latest Git sync operation is GIT_EXPORT and
    // .ord/git/mapping-cache is populated.
    let (_rep, mut first_bridge) = prepare(&f.repo, &mut f.idx, &f.device, &verified, &[]).unwrap();
    let cur_view_id = f.idx.current_view().unwrap().clone();
    let cur_view: View = load_object(&f.repo, &cur_view_id).unwrap();
    let cur_change: Change = load_object(&f.repo, cur_view.default_working_copy()).unwrap();
    let next_wc = Change {
        id: pqvcs_kernel::history::ChangeId::random().unwrap(),
        parents: vec![cur_view.default_working_copy().clone()],
        predecessors: Vec::new(),
        tree: cur_change.tree.clone(),
        description: Vec::new(),
        time: SystemClock.now(),
    };
    let next_wc_id = f.repo.store().put(&next_wc.encode().unwrap()).unwrap();
    let saved_view = View::new_with_workspaces(
        next_wc_id.clone(),
        vec![(b"main".to_vec(), cur_view.default_working_copy().clone())],
        Vec::new(),
        Vec::new(),
    )
    .unwrap();
    crate::ops::record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::SAVE,
        &saved_view,
        &[cur_view.default_working_copy().clone(), next_wc_id],
        None,
    )
    .unwrap();
    finish_with_context(&f.repo, &mut f.idx, &f.device, Some(&mut first_bridge)).unwrap();
    assert_eq!(
        f.idx
            .ops()
            .iter()
            .rev()
            .find(|op| matches!(op.op_type, op_type::GIT_IMPORT | op_type::GIT_EXPORT))
            .map(|op| op.op_type),
        Some(op_type::GIT_EXPORT)
    );

    // Warm up clean status once so wc-state and mapping-cache are steady-state.
    let (_r, mut warm_bridge) =
        prepare_for_status(&f.repo, &mut f.idx, &f.device, &verified).unwrap();
    finish_with_context(&f.repo, &mut f.idx, &f.device, Some(&mut warm_bridge)).unwrap();

    // Part 1: Clean status after GIT_EXPORT must perform zero full mapping-cache reads.
    crate::git::mapping::reset_cache_read_counts();
    let (_r, mut clean_bridge) =
        prepare_for_status(&f.repo, &mut f.idx, &f.device, &verified).unwrap();
    assert!(
        clean_bridge.sync_point(&f.idx).is_some(),
        "clean prepare_for_status must retain header-only sync_point on BridgeContext"
    );
    finish_with_context(&f.repo, &mut f.idx, &f.device, Some(&mut clean_bridge)).unwrap();
    assert_eq!(
        crate::git::mapping::full_cache_read_count(),
        0,
        "clean status after GIT_EXPORT must not perform full mapping-cache reads"
    );

    // Part 2: Create a local unexported ord branch (without exporting it yet),
    // then make a Git commit so prepare_for_status runs GIT_IMPORT. The latest
    // sync op is now GIT_IMPORT, so finish_with_context must load the mapping
    // and export the unexported local branch to Git.
    let cur_view_id = f.idx.current_view().unwrap().clone();
    let cur_view: View = load_object(&f.repo, &cur_view_id).unwrap();
    let cur_change: Change = load_object(&f.repo, cur_view.default_working_copy()).unwrap();
    let local_rev = Change {
        id: pqvcs_kernel::history::ChangeId::random().unwrap(),
        parents: cur_change.parents.clone(),
        predecessors: Vec::new(),
        tree: cur_change.tree.clone(),
        description: b"unexported local branch".to_vec(),
        time: SystemClock.now(),
    };
    let local_rev_id = f.repo.store().put(&local_rev.encode().unwrap()).unwrap();
    let mut branches = cur_view.branches().to_vec();
    branches.push((b"local-only".to_vec(), local_rev_id.clone()));
    let branch_view = View::new_with_workspaces(
        cur_view.default_working_copy().clone(),
        branches,
        cur_view.tags().to_vec(),
        Vec::new(),
    )
    .unwrap();
    crate::ops::record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::SAVE,
        &branch_view,
        &[local_rev_id, cur_view.default_working_copy().clone()],
        None,
    )
    .unwrap();

    fs::write(f.repo.root().join("git_side.txt"), b"from git\n").unwrap();
    assert!(std::process::Command::new("git")
        .args(["add", "git_side.txt"])
        .current_dir(f.repo.root())
        .status()
        .unwrap()
        .success());
    assert!(std::process::Command::new("git")
        .args(["commit", "-q", "-m", "git side commit"])
        .current_dir(f.repo.root())
        .status()
        .unwrap()
        .success());

    let (_r, mut import_bridge) =
        prepare_for_status(&f.repo, &mut f.idx, &f.device, &verified).unwrap();
    assert_eq!(
        f.idx
            .ops()
            .iter()
            .rev()
            .find(|op| matches!(op.op_type, op_type::GIT_IMPORT | op_type::GIT_EXPORT))
            .map(|op| op.op_type),
        Some(op_type::GIT_IMPORT)
    );
    finish_with_context(&f.repo, &mut f.idx, &f.device, Some(&mut import_bridge)).unwrap();
    assert_eq!(
        f.idx
            .ops()
            .iter()
            .rev()
            .find(|op| matches!(op.op_type, op_type::GIT_IMPORT | op_type::GIT_EXPORT))
            .map(|op| op.op_type),
        Some(op_type::GIT_EXPORT),
        "finish_with_context after GIT_IMPORT must export unexported local revisions"
    );
    let ref_check = std::process::Command::new("git")
        .args(["show-ref", "--verify", "--quiet", "refs/heads/local-only"])
        .current_dir(f.repo.root())
        .status()
        .unwrap();
    assert!(
        ref_check.success(),
        "unexported local-only branch must be exported to Git"
    );
}
