use std::collections::BTreeMap;

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::ops::PendingOp;
use pqvcs_cli_core::wc::tree::TreeCache;
use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, EntryKind, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel_store::FsStoreBatch;

use super::dir_cache::checkout_probe;
use super::tests::{current_flat, tree_of, with};
use super::{execute_transaction, CheckoutTx};
use crate::wc::state::{Entry, PathState, WcState};
use crate::wc::test_support::{
    assert_no_temp_files, current_tree, file, read, root, setup, snap_changed as snap, write,
};

fn stage_tx_view<'a>(
    repo: &'a pqvcs_cli_core::repo::Repo,
    view_id: &ObjectId,
    to: &ObjectId,
    description: &[u8],
) -> (FsStoreBatch<'a>, ObjectId, View) {
    let view = pqvcs_cli_core::helpers::load_view(repo.store(), view_id).unwrap();
    let prev_wc = repo.workspace_working_copy(&view).unwrap().clone();
    let new_change = Change {
        id: ChangeId::random().unwrap(),
        parents: vec![prev_wc],
        predecessors: Vec::new(),
        tree: to.clone(),
        description: description.to_vec(),
        time: SystemClock.now(),
    };
    let batch = repo.store().batch();
    let rev_id = batch.put(&new_change.encode().unwrap()).unwrap();
    let next_view = view
        .with_workspace_revision(repo.workspace_name().as_bytes(), rev_id.clone())
        .unwrap();
    batch.put(&next_view.encode().unwrap()).unwrap();
    (batch, rev_id, next_view)
}

#[test]
fn execute_transaction_plans_once_reuses_cached_blobs_and_drops_blobs_on_return() {
    struct BudgetReset;
    impl Drop for BudgetReset {
        fn drop(&mut self) {
            checkout_probe::set_blob_cache_budget(None);
        }
    }

    let mut f = setup();
    write(&f, "existing_a.txt", b"old-a");
    write(&f, "existing_b.txt", b"old-b");
    assert!(snap(&mut f));
    let from = current_tree(&f);

    // Mix of existing-dir writes (eligible for Linux pre-staging) and new-dir
    // writes (staged in Step 4) plus an executable file.
    let mut map = current_flat(&f);
    map = with(map, "existing_a.txt", Some(file(&f, b"new-a-payload")));
    map = with(map, "existing_b.txt", Some(file(&f, b"new-b-payload")));
    map = with(map, "newdir/c.txt", Some(file(&f, b"new-c-payload")));
    map = with(
        map,
        "newdir/run.sh",
        Some(Entry {
            kind: EntryKind::Executable,
            target: file(&f, b"#!/bin/sh\necho ok\n").target,
        }),
    );
    let to = tree_of(&f, &map);
    let view_id = f.idx.current_view().unwrap().clone();
    let (batch, rev_id, next_view) = stage_tx_view(&f.repo, &view_id, &to, b"single plan test");

    checkout_probe::reset();
    let res = execute_transaction(
        &f.repo,
        &mut f.idx,
        &f.device,
        CheckoutTx {
            from: &from,
            to: &to,
            ops: &[PendingOp {
                op_type: op_type::RESTORE,
                view: &next_view,
                created: std::slice::from_ref(&rev_id),
                second_input: None,
            }],
            batch: Some(batch),
            wc_state: None,
            cached_trees: None,
            head_transition: None,
            skip_checkout: false,
        },
    )
    .unwrap();
    let counts = checkout_probe::counts();

    assert_eq!(
        counts.plan_runs, 1,
        "execute_transaction must run tree planning exactly once: {counts:?}"
    );
    assert_eq!(
        counts.blob_handoff_hits, 4,
        "all 4 in-budget target blobs must hit cached planning blobs: {counts:?}"
    );
    assert_eq!(
        counts.blob_handoff_misses, 0,
        "no in-budget target blob should re-read from the store: {counts:?}"
    );
    assert_eq!(read(&f, "existing_a.txt").unwrap(), b"new-a-payload");
    assert_eq!(read(&f, "existing_b.txt").unwrap(), b"new-b-payload");
    assert_eq!(read(&f, "newdir/c.txt").unwrap(), b"new-c-payload");
    assert_eq!(read(&f, "newdir/run.sh").unwrap(), b"#!/bin/sh\necho ok\n");
    assert_no_temp_files(&root(&f));

    // CheckoutTxResult.cached_trees must retain kinds while dropping decoded blobs.
    let returned_trees = res.cached_trees.expect("cached_trees returned");
    let check_cache = TreeCache::with_cached_trees(f.repo.store(), returned_trees);
    let target_a = &map[b"existing_a.txt".as_slice()].target;
    assert!(
        check_cache.is_inspected(target_a),
        "returned CachedTrees must retain object kinds"
    );
    assert!(
        check_cache.get_blob(target_a).is_none(),
        "returned CachedTrees must drop decoded blob payloads"
    );
    assert_eq!(check_cache.blob_bytes(), 0);

    // Part 2: Budget enforcement and FileManifest fallback during execute_transaction.
    let _reset = BudgetReset;
    checkout_probe::set_blob_cache_budget(Some((16, 10)));

    let from2 = current_tree(&f);
    let small1 = file(&f, b"12345678"); // 8 bytes -> fits
    let small2 = file(&f, b"abcdefgh"); // 8 bytes -> fits (total 16)
    let over_budget = file(&f, b"overflow"); // 8 bytes -> over total budget
    let over_single = file(&f, b"twelve-bytes"); // 12 bytes -> over max_blob_bytes
    let chunked_payload = vec![b'C'; 1_200_000];
    let manifest_id = store_file(
        f.repo.store(),
        f.repo.config().hash,
        &chunked_payload,
        &ChunkerParams::default(),
    )
    .unwrap();
    let mut map2 = BTreeMap::new();
    map2.insert(b"s1.txt".to_vec(), small1);
    map2.insert(b"s2.txt".to_vec(), small2);
    map2.insert(b"over_budget.txt".to_vec(), over_budget);
    map2.insert(b"over_single.txt".to_vec(), over_single);
    map2.insert(
        b"manifest.bin".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: manifest_id,
        },
    );
    let to2 = tree_of(&f, &map2);
    let view_id2 = f.idx.current_view().unwrap().clone();
    let (batch2, rev_id2, next_view2) =
        stage_tx_view(&f.repo, &view_id2, &to2, b"budget fallback test");

    checkout_probe::reset();
    execute_transaction(
        &f.repo,
        &mut f.idx,
        &f.device,
        CheckoutTx {
            from: &from2,
            to: &to2,
            ops: &[PendingOp {
                op_type: op_type::RESTORE,
                view: &next_view2,
                created: std::slice::from_ref(&rev_id2),
                second_input: None,
            }],
            batch: Some(batch2),
            wc_state: None,
            cached_trees: None,
            head_transition: None,
            skip_checkout: false,
        },
    )
    .unwrap();
    let c2 = checkout_probe::counts();
    assert_eq!(c2.plan_runs, 1);
    assert!(
        c2.blob_cache_peak_bytes <= 16,
        "blob cache must respect configured budget: {c2:?}"
    );
    assert_eq!(c2.blob_handoff_hits, 2, "expected 2 in-budget hits: {c2:?}");
    assert_eq!(
        c2.blob_handoff_misses, 3,
        "expected 3 fallback misses (over budget, over single, manifest): {c2:?}"
    );
    assert_eq!(read(&f, "s1.txt").unwrap(), b"12345678");
    assert_eq!(read(&f, "s2.txt").unwrap(), b"abcdefgh");
    assert_eq!(read(&f, "over_budget.txt").unwrap(), b"overflow");
    assert_eq!(read(&f, "over_single.txt").unwrap(), b"twelve-bytes");
    assert_eq!(read(&f, "manifest.bin").unwrap(), chunked_payload);
}

#[test]
fn execute_transaction_upfront_plan_error_still_reports_recorded_then_failed() {
    let mut f = setup();
    write(&f, "a.txt", b"v1");
    assert!(snap(&mut f));
    let from = current_tree(&f);

    // Point `to` at a missing ObjectId so `compute_upfront_plan` returns Err
    // and `run_with_coalesced` must re-run planning and surface RecordedThenFailed.
    let missing_to =
        ObjectId::from_digest(f.repo.config().hash, &[0xAB; 48]).expect("valid sha384 digest");
    let view_id = f.idx.current_view().unwrap().clone();
    let (batch, rev_id, next_view) = stage_tx_view(&f.repo, &view_id, &missing_to, b"missing tree");

    checkout_probe::reset();
    let err = execute_transaction(
        &f.repo,
        &mut f.idx,
        &f.device,
        CheckoutTx {
            from: &from,
            to: &missing_to,
            ops: &[PendingOp {
                op_type: op_type::RESTORE,
                view: &next_view,
                created: std::slice::from_ref(&rev_id),
                second_input: None,
            }],
            batch: Some(batch),
            wc_state: None,
            cached_trees: None,
            head_transition: None,
            skip_checkout: false,
        },
    )
    .unwrap_err();
    assert!(
        matches!(err, CliError::RecordedThenFailed { .. }),
        "expected RecordedThenFailed when target tree is missing, got {err:?}"
    );
}

#[test]
fn execute_transaction_from_eq_to_with_prior_unmat_materializes_path() {
    let mut f = setup();
    write(&f, "a.txt", b"hello-unmat");
    assert!(snap(&mut f));
    let tree = current_tree(&f);

    // Simulate a previously unmaterialized path in WcState while `from == to`:
    // remove `a.txt` from disk and mark it Unmaterialized in WcState.
    std::fs::remove_file(root(&f).join("a.txt")).unwrap();
    let mut state = WcState::load(&f.repo).unwrap();
    let entry = current_flat(&f)[b"a.txt".as_slice()].clone();
    state.records.insert(
        b"a.txt".to_vec(),
        crate::wc::state::WcRecord {
            state: PathState::Unmaterialized {
                entry,
                reason: b"simulated-prior-unmat".to_vec(),
            },
            size: 0,
            mtime_ns: 0,
            fingerprint: None,
        },
    );

    let view_id = f.idx.current_view().unwrap().clone();
    let (batch, rev_id, next_view) =
        stage_tx_view(&f.repo, &view_id, &tree, b"from == to prior_unmat");

    checkout_probe::reset();
    execute_transaction(
        &f.repo,
        &mut f.idx,
        &f.device,
        CheckoutTx {
            from: &tree,
            to: &tree,
            ops: &[PendingOp {
                op_type: op_type::RESTORE,
                view: &next_view,
                created: std::slice::from_ref(&rev_id),
                second_input: None,
            }],
            batch: Some(batch),
            wc_state: Some(state),
            cached_trees: None,
            head_transition: None,
            skip_checkout: false,
        },
    )
    .unwrap();
    let counts = checkout_probe::counts();
    assert_eq!(counts.plan_runs, 1);
    assert_eq!(
        read(&f, "a.txt").unwrap(),
        b"hello-unmat",
        "from == to with prior_unmat must still inspect and materialize previously unmaterialized path"
    );
}
