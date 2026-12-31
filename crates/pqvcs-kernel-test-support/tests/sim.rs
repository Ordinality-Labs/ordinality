#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use std::io;

use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::store::{MemoryStore, ObjectStore};
use pqvcs_kernel::KernelError;
use pqvcs_kernel_test_support::sim::{
    FaultInjectingStore, FaultKind, FaultPlan, FaultPoint, SimConfig, SimRng, SimScheduler,
};

#[test]
fn rng_has_stable_output_and_handles_empty_shuffle() {
    let mut rng = SimRng::new(0);
    assert_eq!(rng.seed(), 0);
    assert_eq!(rng.next_u64(), 0xe220_a839_7b1d_cdaf);
    assert_eq!(rng.next_u64(), 0x6e78_9e6a_a1b9_65f4);
    assert_eq!(rng.gen_range(1), 0);
    assert!(!rng.gen_bool_ratio(0, 1));
    assert!(rng.gen_bool_ratio(1, 1));
    rng.shuffle::<u8>(&mut []);
    let mut values = [1, 2, 3, 4];
    rng.shuffle(&mut values);
    values.sort_unstable();
    assert_eq!(values, [1, 2, 3, 4]);
}

#[test]
fn scheduler_distinguishes_completion_and_exhaustion() {
    let mut scheduler = SimScheduler::new(SimConfig::new(42, 1));
    assert_eq!(scheduler.step(&[], |_| unreachable!()), Ok(None));
    assert_eq!(scheduler.step(&[5], |_| ("put", "ok".into())), Ok(Some(5)));
    assert_eq!(scheduler.step(&[], |_| unreachable!()), Ok(None));
    let error = scheduler.step(&[5], |_| unreachable!()).unwrap_err();
    assert!(error.contains("ORD_SIM_SEED=42"));
    assert!(error.contains("step 0 actor 5 put: ok"));
}

#[test]
fn scripted_faults_take_precedence_and_count_by_point() {
    let mut plan = FaultPlan::seeded(7, 1, 1);
    let default_fault = Some(FaultKind::IoError(io::ErrorKind::PermissionDenied));
    plan.fail_on_call(FaultPoint::Sync, 2, FaultKind::CrashAbort);
    assert_eq!(plan.next_fault(FaultPoint::Sync), default_fault);
    assert_eq!(plan.next_fault(FaultPoint::StageWrite), default_fault);
    assert_eq!(
        plan.next_fault(FaultPoint::Sync),
        Some(FaultKind::CrashAbort)
    );
    assert_eq!(plan.next_fault(FaultPoint::Sync), default_fault);
    assert_eq!(plan.injected_count(), 4);
}

#[test]
fn batch_variants_share_fault_counters_and_bound_the_dispatch_trace() {
    let mut plan = FaultPlan::default();
    plan.fail_on_call(FaultPoint::PutBatch, 2, FaultKind::CrashAbort);
    plan.fail_on_call(
        FaultPoint::Get,
        1,
        FaultKind::IoError(io::ErrorKind::PermissionDenied),
    );
    let store = FaultInjectingStore::new(MemoryStore::new(HashAlgorithm::Sha384), plan, 2);
    assert!(store.put_batch(&[]).unwrap().is_empty());
    assert!(matches!(
        store.put_prepared_batch(Vec::new()),
        Err(KernelError::Io(error)) if error.kind() == io::ErrorKind::Interrupted
    ));
    assert_eq!(
        store.put_prepared_batch_reclaim(Vec::new()).unwrap(),
        (Vec::new(), Vec::new())
    );
    assert!(matches!(
        store.get_batch(&[]),
        Err(KernelError::Io(error)) if error.kind() == io::ErrorKind::PermissionDenied
    ));
    assert!(store.get_batch(&[]).unwrap().is_empty());
    assert_eq!(store.injected_count(), 2);
    let trace = store.trace();
    assert_eq!(trace.events().len(), 2);
    assert!(trace
        .format_for_failure(7)
        .contains("3 further events omitted"));
}
