//! Repeatable benchmark comparing merge engine v1 (dense DP) vs v2 (linear-space
//! Myers LCS) and measuring runtime and peak/total heap allocations across large
//! text files and high hunk counts.
//!
//! Run with:
//! `CARGO_PROFILE_DEV_OPT_LEVEL=3 cargo run --locked -p pqvcs-server-ops-core --example merge_bench`

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use pqvcs_server_ops_core::merge::{
    merge_base_set, BaseSnapshot, MergeInput, MergeLimits, MergeOutcome, TreeEntry, TreeObjectMode,
    TreeSnapshot,
};
use pqvcs_wire::merge::{MERGE_ENGINE_VERSION_V1, MERGE_ENGINE_VERSION_V2};
use pqvcs_wire::policy::{Policy, Rule, Voter};

struct CountingAllocator;

static LIVE_BYTES: AtomicUsize = AtomicUsize::new(0);
static PEAK_BYTES: AtomicUsize = AtomicUsize::new(0);
static TOTAL_ALLOC_BYTES: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            let size = layout.size();
            TOTAL_ALLOC_BYTES.fetch_add(size, Ordering::Relaxed);
            let live = LIVE_BYTES.fetch_add(size, Ordering::Relaxed) + size;
            PEAK_BYTES.fetch_max(live, Ordering::Relaxed);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE_BYTES.fetch_sub(layout.size(), Ordering::Relaxed);
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator;

fn reset_alloc_stats() -> usize {
    let base_live = LIVE_BYTES.load(Ordering::Relaxed);
    PEAK_BYTES.store(base_live, Ordering::Relaxed);
    TOTAL_ALLOC_BYTES.store(0, Ordering::Relaxed);
    base_live
}

fn text_policy() -> Policy {
    Policy {
        domain: [9; 16],
        repo: Some([8; 16]),
        epoch: 1,
        previous: vec![0; 48],
        proposer_account: [1; 16],
        proposer_key: [2; 48],
        update_threshold: 1,
        voters: vec![Voter {
            account: [3; 16],
            typed_pk: b"typed-test-key".to_vec(),
            role: 1,
        }],
        e5_human: 4,
        e5_agent: 4,
        wait_enabled: false,
        max_requests: 1,
        request_lifetime_ms: 1,
        rules: vec![Rule::Merge {
            pattern: b"**".to_vec(),
            mode: 1,
        }],
    }
}

fn snapshot(tag: u8, bytes: Vec<u8>) -> TreeSnapshot {
    let entry = TreeEntry::new(TreeObjectMode::Blob, vec![tag; 48], bytes).expect("entry");
    TreeSnapshot::new(vec![(b"bench.txt".to_vec(), entry)]).expect("snapshot")
}

fn build_localized_case(lines: usize) -> (TreeSnapshot, TreeSnapshot, TreeSnapshot) {
    let base_lines: Vec<String> = (0..lines).map(|i| format!("line-{i:06}\n")).collect();
    let mut main_lines = base_lines.clone();
    let mut source_lines = base_lines.clone();
    main_lines[5] = "main-edit-near-start\n".to_string();
    main_lines[lines / 2] = "main-edit-middle\n".to_string();
    source_lines[lines / 4] = "source-edit-quarter\n".to_string();
    source_lines[lines - 6] = "source-edit-near-end\n".to_string();
    (
        snapshot(1, base_lines.concat().into_bytes()),
        snapshot(2, main_lines.concat().into_bytes()),
        snapshot(3, source_lines.concat().into_bytes()),
    )
}

fn build_high_hunk_case(hunk_pairs: usize) -> (TreeSnapshot, TreeSnapshot, TreeSnapshot) {
    let total_lines = hunk_pairs * 4;
    let base_lines: Vec<String> = (0..total_lines).map(|i| format!("row-{i:06}\n")).collect();
    let mut main_lines = base_lines.clone();
    let mut source_lines = base_lines.clone();
    for h in 0..hunk_pairs {
        main_lines[h * 4] = format!("main-hunk-{h:06}\n");
        source_lines[h * 4 + 2] = format!("source-hunk-{h:06}\n");
    }
    (
        snapshot(1, base_lines.concat().into_bytes()),
        snapshot(2, main_lines.concat().into_bytes()),
        snapshot(3, source_lines.concat().into_bytes()),
    )
}

fn run_case(
    name: &str,
    version: u32,
    base: &TreeSnapshot,
    main: &TreeSnapshot,
    source: &TreeSnapshot,
    policy: &Policy,
    iterations: usize,
) {
    let bases = [BaseSnapshot {
        entry_id: vec![0x01; 48],
        tree: base.clone(),
    }];
    let limits = MergeLimits::interface_default();

    let base_live = reset_alloc_stats();
    let started = Instant::now();
    let mut outcome_label = "ok";
    for _ in 0..iterations {
        match merge_base_set(MergeInput {
            bases: &bases,
            main,
            source,
            policy,
            engine_version: version,
            limits,
        }) {
            Ok(MergeOutcome::Merged(_)) => {}
            Ok(MergeOutcome::Conflict(_)) => outcome_label = "conflict",
            Err(err) => {
                println!(
                    "{name:<30} v{version}  ERROR: {err} (peak_delta={} B, total_alloc={} B)",
                    PEAK_BYTES.load(Ordering::Relaxed).saturating_sub(base_live),
                    TOTAL_ALLOC_BYTES.load(Ordering::Relaxed),
                );
                return;
            }
        }
    }
    let elapsed_us = started.elapsed().as_micros();
    let peak_delta = PEAK_BYTES.load(Ordering::Relaxed).saturating_sub(base_live);
    let total_alloc = TOTAL_ALLOC_BYTES.load(Ordering::Relaxed) / iterations;
    let avg_us = elapsed_us / (iterations as u128);
    println!(
        "{name:<30} v{version}  status={outcome_label:<4} avg={avg_us:>7} us  peak_delta={peak_delta:>10} B  alloc/run={total_alloc:>10} B"
    );
}

fn main() {
    let policy = text_policy();

    println!("=== Merge Engine Benchmark (v1 dense DP vs v2 linear-space Myers + two-pointer) ===");

    let (b2k, m2k, s2k) = build_localized_case(2_000);
    run_case(
        "localized_2000_lines",
        MERGE_ENGINE_VERSION_V1,
        &b2k,
        &m2k,
        &s2k,
        &policy,
        5,
    );
    run_case(
        "localized_2000_lines",
        MERGE_ENGINE_VERSION_V2,
        &b2k,
        &m2k,
        &s2k,
        &policy,
        5,
    );

    let (b10k, m10k, s10k) = build_localized_case(10_000);
    run_case(
        "localized_10000_lines",
        MERGE_ENGINE_VERSION_V1,
        &b10k,
        &m10k,
        &s10k,
        &policy,
        1,
    );
    run_case(
        "localized_10000_lines",
        MERGE_ENGINE_VERSION_V2,
        &b10k,
        &m10k,
        &s10k,
        &policy,
        5,
    );

    let (b20k, m20k, s20k) = build_localized_case(20_000);
    run_case(
        "localized_20000_lines",
        MERGE_ENGINE_VERSION_V1,
        &b20k,
        &m20k,
        &s20k,
        &policy,
        1,
    );
    run_case(
        "localized_20000_lines",
        MERGE_ENGINE_VERSION_V2,
        &b20k,
        &m20k,
        &s20k,
        &policy,
        5,
    );

    let (bh, mh, sh) = build_high_hunk_case(400);
    run_case(
        "high_hunks_800_total",
        MERGE_ENGINE_VERSION_V1,
        &bh,
        &mh,
        &sh,
        &policy,
        3,
    );
    run_case(
        "high_hunks_800_total",
        MERGE_ENGINE_VERSION_V2,
        &bh,
        &mh,
        &sh,
        &policy,
        3,
    );
}
