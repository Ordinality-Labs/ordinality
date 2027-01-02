use std::path::PathBuf;
use std::sync::Arc;

use crate::wc::ignore::IgnoreRules;
use crate::wc::scan::dir_fd::OwnedDirAnchor;
use crate::wc::scan::parallel::{
    last_scan_preread_fallbacks, last_scan_preread_files, run_coordinator_slot_panic_probe,
    set_wait_for_preread_drain, DirSlot, WorkItem, WorkQueue,
};
use crate::wc::test_support::{setup, snap_report as snap, write};

use super::{assert_scans_equivalent, scan_with_config, PrereadBudgetGuard};

struct WaitForPrereadDrainGuard;

impl WaitForPrereadDrainGuard {
    fn enable() -> Self {
        set_wait_for_preread_drain(true);
        Self
    }
}

impl Drop for WaitForPrereadDrainGuard {
    fn drop(&mut self) {
        set_wait_for_preread_drain(false);
    }
}

#[test]
fn parallel_streaming_reuses_preread_budget_across_directories() {
    let mut f = setup();
    let dir_count = 32usize;
    let files_per_dir = 3usize;
    let file_size = 1024usize;
    let total_files = dir_count.saturating_mul(files_per_dir);

    for d in 0..dir_count {
        for i in 0..files_per_dir {
            write(
                &f,
                &format!("dir_{d:02}/item_{i}.txt"),
                format!("init-{d}-{i}").as_bytes(),
            );
        }
    }
    let _ = snap(&mut f);

    // Modify all 96 files to 1 KiB each (~96 KiB total dirty bytes).
    for d in 0..dir_count {
        for i in 0..files_per_dir {
            let mut body = vec![b'a' + u8::try_from((d + i) % 26).unwrap(); file_size];
            body[0] = u8::try_from(d & 0xff).unwrap();
            body[1] = u8::try_from(i & 0xff).unwrap();
            write(&f, &format!("dir_{d:02}/item_{i}.txt"), &body);
        }
    }

    let (serial, serial_bg) = scan_with_config(&f, &[], 1, 0);
    assert_eq!(serial_bg, 0);

    // A 4 KiB budget can hold at most 3 of these 1 KiB encoded blobs at once.
    // Streaming completed directories on the coordinator must continuously
    // release consumed pre-read bytes so workers pre-read well beyond the
    // single-budget capacity across the 32 directories.
    //
    // Enable deterministic preread-drain pacing so fast background workers
    // cannot exhaust all 32 tiny directories with fallback entries before the
    // coordinator is scheduled on busy/low-core CI runners.
    let budget_bytes = 4096usize;
    let single_budget_capacity = budget_bytes / file_size;
    let _budget_guard = PrereadBudgetGuard::set(budget_bytes);
    let _drain_guard = WaitForPrereadDrainGuard::enable();
    let (par, par_bg) = scan_with_config(&f, &[], 4, 0);
    let preread = last_scan_preread_files();
    let fallbacks = last_scan_preread_fallbacks();

    assert!(par_bg > 0, "expected background workers to run");
    assert_eq!(
        preread.saturating_add(fallbacks),
        total_files,
        "every dirty file must be either pre-read or deferred"
    );
    assert!(
        preread > single_budget_capacity,
        "expected streaming budget reuse to pre-read more than single-budget capacity ({single_budget_capacity}), got preread={preread}, fallbacks={fallbacks}"
    );
    assert_scans_equivalent(&serial, &par);
}

#[test]
fn parallel_coordinator_slot_wait_wakes_on_worker_panic() {
    let err = run_coordinator_slot_panic_probe(3)
        .expect_err("coordinator waiting on DirSlot must wake and return error on worker panic");
    assert!(
        err.to_string().contains("panicked"),
        "unexpected error: {err}"
    );
}

#[test]
fn work_queue_pops_lexicographic_frontier_first() {
    let queue = WorkQueue::new();
    let rules = Arc::new(IgnoreRules::new());
    let make_dir = |rel: &[u8]| WorkItem::Dir {
        abs: PathBuf::new(),
        anchor: OwnedDirAnchor::none(),
        rel: rel.to_vec(),
        ignored: false,
        in_scope: true,
        rules: Arc::clone(&rules),
        slot: Arc::new(DirSlot::new()),
    };

    let mut items = vec![
        make_dir(b"d1"),
        make_dir(b"d0-extra"),
        make_dir(b"d0/b"),
        make_dir(b"d0/a"),
        make_dir(b"a"),
    ];
    queue.push_many(&mut items);

    let mut popped = Vec::new();
    while let Some(item) = queue.pop() {
        match item {
            WorkItem::Dir { rel, .. } => popped.push(rel),
            WorkItem::Chunk { .. } => panic!("unexpected chunk item"),
        }
        if popped.len() == 5 {
            queue.cancel();
        }
    }

    assert_eq!(
        popped,
        vec![
            b"a".to_vec(),
            b"d0/a".to_vec(),
            b"d0/b".to_vec(),
            b"d0-extra".to_vec(),
            b"d1".to_vec(),
        ]
    );
}
