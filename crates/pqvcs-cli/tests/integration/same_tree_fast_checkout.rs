//! Integration tests verifying that same-tree `ord switch` and `ord undo`
//! bypass `.ord/checkout-pending` and full checkout barriers while still
//! committing `.ord/head`, oplog entries, and empty checkout reports.

use std::cell::Cell;
use std::fs;
use std::rc::Rc;

use pqvcs_cli::head::{self, LocalHead};
use pqvcs_cli::ops::OpIndex;
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli::wc::checkout::fault::{self, Point};
use pqvcs_cli_test_support::git::{ok_ord_in_process, run_ord_in_process};
use pqvcs_cli_test_support::{stdout, OrdHarness};
use pqvcs_kernel::record::op_type;

struct FaultGuard;
impl Drop for FaultGuard {
    fn drop(&mut self) {
        fault::clear();
    }
}

fn read_local_head(ord: &OrdHarness) -> Option<LocalHead> {
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    head::read(&repo).unwrap()
}

fn oplog_ops(ord: &OrdHarness) -> Vec<u64> {
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    idx.ops().iter().map(|entry| entry.op_type).collect()
}

#[test]
fn same_tree_switch_and_undo_skip_checkout_marker_while_different_tree_writes_it() {
    let ord = OrdHarness::shared("same-tree-fast-checkout");
    ok_ord_in_process(&ord, &["init", "--no-git"]);

    fs::write(ord.work().join("a.txt"), b"v1\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "base"]);

    // Create a branch `feat` pointing to the exact same tree as `main`.
    ok_ord_in_process(&ord, &["branch", "create", "feat"]);

    // Also create a divergent branch `other` with a different tree for the control check.
    ok_ord_in_process(&ord, &["switch", "-c", "other"]);
    fs::write(ord.work().join("b.txt"), b"different\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "other commit"]);
    ok_ord_in_process(&ord, &["switch", "main"]);

    let marker_path = ord.work().join(".ord/checkout-pending");
    assert!(!marker_path.exists());

    // 1. Same-tree `ord switch feat --json`: must NOT write `.ord/checkout-pending`
    //    or enter full checkout.
    let ops_before_switch = oplog_ops(&ord).len();
    let switch_fault_hit = Rc::new(Cell::new(false));
    let switch_out = {
        let hit = Rc::clone(&switch_fault_hit);
        fault::set(move |point| {
            let tripped = matches!(point, Point::MarkerWritten | Point::Started);
            if tripped {
                hit.set(true);
            }
            tripped
        });
        let _guard = FaultGuard;
        run_ord_in_process(&ord, &["switch", "feat", "--json"])
    };
    assert_eq!(
        switch_out.status.code(),
        Some(0),
        "same-tree switch should not trigger checkout marker: {}",
        String::from_utf8_lossy(&switch_out.stderr)
    );
    assert!(!switch_fault_hit.get());
    assert!(!marker_path.exists());
    assert_eq!(
        read_local_head(&ord),
        Some(LocalHead::Attached(b"feat".to_vec()))
    );
    let ops_after_switch = oplog_ops(&ord);
    assert_eq!(ops_after_switch.len(), ops_before_switch + 1);
    assert_eq!(ops_after_switch.last().copied(), Some(op_type::SWITCH));
    let switch_json = stdout(&switch_out);
    assert!(
        switch_json.contains("\"updated\":0,\"removed\":0"),
        "{switch_json}"
    );

    // 2. Same-tree `ord undo --json` (undoing the switch back to `main`):
    //    must NOT write `.ord/checkout-pending` or enter full checkout.
    let ops_before_undo = ops_after_switch.len();
    let undo_fault_hit = Rc::new(Cell::new(false));
    let undo_out = {
        let hit = Rc::clone(&undo_fault_hit);
        fault::set(move |point| {
            let tripped = matches!(point, Point::MarkerWritten | Point::Started);
            if tripped {
                hit.set(true);
            }
            tripped
        });
        let _guard = FaultGuard;
        run_ord_in_process(&ord, &["undo", "--json"])
    };
    assert_eq!(
        undo_out.status.code(),
        Some(0),
        "same-tree undo should not trigger checkout marker: {}",
        String::from_utf8_lossy(&undo_out.stderr)
    );
    assert!(!undo_fault_hit.get());
    assert!(!marker_path.exists());
    assert_eq!(
        read_local_head(&ord),
        Some(LocalHead::Attached(b"main".to_vec()))
    );
    let ops_after_undo = oplog_ops(&ord);
    assert_eq!(ops_after_undo.len(), ops_before_undo + 1);
    assert_eq!(ops_after_undo.last().copied(), Some(op_type::UNDO));
    let undo_json = stdout(&undo_out);
    assert!(
        undo_json.contains(
            "\"checkout\":{\"written\":0,\"removed\":0,\"rescued\":0,\"unmaterialized\":0,\"pending\":0}"
        ),
        "{undo_json}"
    );

    // 3. Control check: different-tree `ord switch other` MUST write
    //    `.ord/checkout-pending` and hit `Point::MarkerWritten`.
    let diff_fault_hit = Rc::new(Cell::new(false));
    let diff_out = {
        let hit = Rc::clone(&diff_fault_hit);
        fault::set(move |point| {
            let tripped = *point == Point::MarkerWritten;
            if tripped {
                hit.set(true);
            }
            tripped
        });
        let _guard = FaultGuard;
        run_ord_in_process(&ord, &["switch", "other"])
    };
    assert_ne!(diff_out.status.code(), Some(0));
    assert!(
        diff_fault_hit.get(),
        "different-tree switch must hit Point::MarkerWritten"
    );
    assert!(
        marker_path.exists(),
        "different-tree switch must leave .ord/checkout-pending on crash"
    );
}
