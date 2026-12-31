use super::tests::{current_flat, tree_of, with};
use super::{retry_pending_with_state, state, PathState, WcState};
use crate::wc::test_support::{current_tree, file, go, root, setup, snap_changed as snap, write};
use std::collections::BTreeMap;
use std::fs;

fn seed_many_files(f: &mut pqvcs_cli_core::ops::test_support::Fixture, count: usize) {
    for i in 0..count {
        let name = format!("f{i:03}.txt");
        let body = format!("body-{i:03}\n");
        write(f, &name, body.as_bytes());
    }
    assert!(snap(f));
    // Ensure we start from a clean base `.ord/wc-state` with no journal.
    let base = WcState::load(&f.repo).unwrap();
    base.save(&f.repo).unwrap();
}

#[test]
fn small_checkout_appends_journal_delta_matching_full_save() {
    let mut f = setup();
    seed_many_files(&mut f, 60);

    let base_path = state::path(&f.repo);
    let jpath = state::journal_path(&f.repo);
    let base_bytes = fs::read(&base_path).unwrap();
    assert!(!jpath.exists());

    let orig = current_flat(&f);
    let target = with(orig, "f000.txt", Some(file(&f, b"updated-content\n")));
    let target = with(target, "f001.txt", None);
    let to = tree_of(&f, &target);

    let _report = go(&mut f, &to);

    assert_eq!(
        fs::read(&base_path).unwrap(),
        base_bytes,
        "small checkout must not rewrite base .ord/wc-state"
    );
    assert!(
        jpath.exists(),
        "small checkout must append delta frame to .ord/wc-state.journal"
    );

    let reloaded = WcState::load(&f.repo).unwrap();
    let full_dir = f.repo.root().join(".full-save-check");
    fs::create_dir_all(&full_dir).unwrap();
    reloaded.save_to(&full_dir).unwrap();
    let from_full = WcState::load_from(&full_dir.join(state::FILE_NAME)).unwrap();
    assert_eq!(reloaded.written_ms, from_full.written_ms);
    assert_eq!(reloaded.records, from_full.records);
}

#[allow(clippy::permissions_set_readonly_false)]
#[test]
fn retry_pending_with_state_appends_journal_delta_without_rewriting_base() {
    let mut f = setup();
    seed_many_files(&mut f, 60);

    let locked_path = root(&f).join("f000.txt");
    let mut perm = fs::metadata(&locked_path).unwrap().permissions();
    perm.set_readonly(true);
    fs::set_permissions(&locked_path, perm.clone()).unwrap();

    let orig = current_flat(&f);
    let target = with(orig, "f000.txt", Some(file(&f, b"replacement\n")));
    let to = tree_of(&f, &target);
    let first = go(&mut f, &to);
    assert!(
        first.pending.iter().any(|p| p == b"f000.txt"),
        "expected f000.txt to be pending, got {:?}",
        first.pending
    );

    // Compact to a clean base snapshot holding the Pending record.
    let pending_state = WcState::load(&f.repo).unwrap();
    pending_state.save(&f.repo).unwrap();
    let base_path = state::path(&f.repo);
    let jpath = state::journal_path(&f.repo);
    let base_bytes = fs::read(&base_path).unwrap();
    assert!(!jpath.exists());

    // Clear read-only bit and retry pending path.
    perm.set_readonly(false);
    fs::set_permissions(&locked_path, perm).unwrap();

    let (_report, next) = retry_pending_with_state(&f.repo, &mut f.idx, &f.device).unwrap();
    let next = next.expect("retry_pending_with_state returns updated WcState");

    assert_eq!(
        fs::read(&base_path).unwrap(),
        base_bytes,
        "retry_pending_with_state must append journal delta instead of rewriting base"
    );
    assert!(
        jpath.exists(),
        "retry_pending_with_state must create journal"
    );

    let reloaded = WcState::load(&f.repo).unwrap();
    assert_eq!(reloaded.written_ms, next.written_ms);
    assert_eq!(reloaded.records, next.records);
    assert!(matches!(
        reloaded
            .records
            .get(b"f000.txt".as_slice())
            .map(|r| &r.state),
        Some(PathState::Normal(_))
    ));
}

#[test]
fn noop_checkout_skips_writes_while_cold_start_creates_base() {
    let mut f = setup();
    seed_many_files(&mut f, 60);

    let base_path = state::path(&f.repo);
    let jpath = state::journal_path(&f.repo);
    let base_bytes = fs::read(&base_path).unwrap();
    let base_mtime = fs::metadata(&base_path).unwrap().modified().unwrap();
    assert!(!jpath.exists());

    // No-op checkout against an existing on-disk base must not write base or journal.
    let same_tree = current_tree(&f);
    let _report = go(&mut f, &same_tree);
    assert!(!jpath.exists(), "no-op checkout must not create journal");
    assert_eq!(fs::read(&base_path).unwrap(), base_bytes);
    assert_eq!(
        fs::metadata(&base_path).unwrap().modified().unwrap(),
        base_mtime,
        "no-op checkout must not rewrite base .ord/wc-state"
    );

    // Cold-start checkout with no on-disk `.ord/wc-state` must create the base file.
    fs::remove_file(&base_path).unwrap();
    assert!(!base_path.exists());
    let empty_tree = tree_of(&f, &BTreeMap::new());
    let orig_tree = current_tree(&f);
    let _ = empty_tree;
    let _report = go(&mut f, &orig_tree);
    assert!(
        base_path.exists(),
        "cold-start checkout must create base .ord/wc-state"
    );
    assert!(
        !jpath.exists(),
        "cold-start checkout must write base file, not a journal"
    );
    let loaded = WcState::load(&f.repo).unwrap();
    assert!(loaded.has_on_disk_base());
}

#[test]
fn checkout_transaction_fallback_syncs_staged_wc_state_before_commit_and_flush_dir() {
    use std::cell::RefCell;
    use std::rc::Rc;

    use pqvcs_cli_core::head::{self, HeadTransition, LocalHead};
    use pqvcs_cli_core::ops::PendingOp;
    use pqvcs_kernel::clock::{Clock, SystemClock};
    use pqvcs_kernel::encoding::Canonical;
    use pqvcs_kernel::history::{Change, ChangeId};
    use pqvcs_kernel::record::op_type;
    use pqvcs_kernel::store::ObjectStore;

    use super::transaction::{execute_transaction, CheckoutTx};
    use crate::wc::state::staged_sync_hook;

    let mut f = setup();
    write(&f, "sub/a.txt", b"v1");
    assert!(snap(&mut f));
    let base_path = state::path(&f.repo);
    let prior_base = fs::read(&base_path).unwrap();

    let from = current_tree(&f);
    let orig = current_flat(&f);
    let target = with(orig, "sub/a.txt", Some(file(&f, b"v2")));
    let to = tree_of(&f, &target);

    let batch = f.repo.store().batch();
    let view_id = f.idx.current_view().unwrap().clone();
    let view = pqvcs_cli_core::helpers::load_view(f.repo.store(), &view_id).unwrap();
    let prev_wc = f.repo.workspace_working_copy(&view).unwrap().clone();
    let new_change = Change {
        id: ChangeId::random().unwrap(),
        parents: vec![prev_wc],
        predecessors: Vec::new(),
        tree: to.clone(),
        description: Vec::new(),
        time: SystemClock.now(),
    };
    let rev_id = batch.put(&new_change.encode().unwrap()).unwrap();
    let next_view = view
        .with_workspace_revision(f.repo.workspace_name().as_bytes(), rev_id.clone())
        .unwrap();
    batch.put(&next_view.encode().unwrap()).unwrap();

    let base_path_cb = base_path.clone();
    let ws_dir_cb = f.repo.workspace_dir().to_path_buf();
    let observed = Rc::new(RefCell::new(Vec::<(Vec<u8>, bool)>::new()));
    let observed_cb = Rc::clone(&observed);

    #[cfg(target_os = "linux")]
    {
        super::sync::syncfs_hook::reset();
        super::sync::syncfs_hook::fail_on_call_errno(0, rustix::io::Errno::NOSYS.raw_os_error());
    }
    staged_sync_hook::reset();
    staged_sync_hook::set_on_call(move |_| {
        let base_now = fs::read(&base_path_cb).unwrap();
        let flushed = pqvcs_cli_core::repo::dir_flush_log::take();
        let ws_flushed_after_sub = flushed
            .iter()
            .position(|p| p.ends_with("sub"))
            .is_some_and(|pos| flushed[pos..].iter().any(|p| p == &ws_dir_cb));
        for dir in &flushed {
            pqvcs_cli_core::repo::dir_flush_log::record(dir);
        }
        observed_cb
            .borrow_mut()
            .push((base_now, ws_flushed_after_sub));
    });
    pqvcs_cli_core::repo::dir_flush_log::take();

    execute_transaction(
        &f.repo,
        &mut f.idx,
        &f.device,
        CheckoutTx {
            from: &from,
            to: &to,
            ops: &[PendingOp {
                op_type: op_type::SWITCH,
                view: &next_view,
                created: std::slice::from_ref(&rev_id),
                second_input: None,
            }],
            batch: Some(batch),
            wc_state: None,
            cached_trees: None,
            head_transition: Some(HeadTransition {
                before: head::read(&f.repo).unwrap(),
                next: LocalHead::Attached(b"xplat-fallback".to_vec()),
            }),
            skip_checkout: false,
        },
    )
    .unwrap();

    let sync_calls = staged_sync_hook::take_calls();
    staged_sync_hook::reset();
    assert_eq!(sync_calls, vec![base_path.clone()]);
    let snaps = observed.borrow();
    assert_eq!(snaps.len(), 1);
    assert_eq!(
        snaps[0].0, prior_base,
        "sync_file() must run before commit_nosync()"
    );
    assert!(
        !snaps[0].1,
        "sync_file() must run before flush_dir(workspace_dir)"
    );
    let flushed = pqvcs_cli_core::repo::dir_flush_log::take();
    assert!(
        flushed.iter().any(|p| p == f.repo.workspace_dir()),
        "workspace_dir must be flushed after sync_file() and commit_nosync(): {flushed:?}"
    );
    assert_ne!(fs::read(&base_path).unwrap(), prior_base);
}
