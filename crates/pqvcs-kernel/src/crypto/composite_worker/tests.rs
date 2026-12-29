use super::{thread, AtomicUsize, Ordering, WorkerJob, WorkerOutput, WorkerPool};

#[test]
fn first_call_runs_inline_without_spawning_worker_and_subsequent_calls_reuse_worker() {
    let pool = WorkerPool::new();
    let probes = AtomicUsize::new(0);
    let probe_multi_core = || {
        probes.fetch_add(1, Ordering::Relaxed);
        2
    };

    // 1st call: runs inline on calling thread, does not probe CPUs or spawn worker.
    let (out1, caller1) =
        pool.dispatch_or_inline_with_cpus(WorkerJob::GenerateEcdsa, || 1usize, probe_multi_core);
    assert!(matches!(out1, WorkerOutput::Ecdsa(Ok(_))));
    assert_eq!(caller1, 1);
    assert_eq!(
        probes.load(Ordering::Relaxed),
        0,
        "first composite call must not probe available_parallelism()"
    );
    assert!(
        pool.worker.get().is_none(),
        "first composite call must not initialize pqvcs-composite-key worker"
    );

    // 2nd call: probes CPUs once and initializes the persistent worker.
    let (out2, caller2) =
        pool.dispatch_or_inline_with_cpus(WorkerJob::GenerateEcdsa, || 2usize, probe_multi_core);
    assert!(matches!(out2, WorkerOutput::Ecdsa(Ok(_))));
    assert_eq!(caller2, 2);
    assert_eq!(probes.load(Ordering::Relaxed), 1);
    let worker2 = pool
        .worker
        .get()
        .and_then(Option::as_ref)
        .expect("second composite call must spawn worker on multi-core host");
    let worker2_ptr = std::ptr::from_ref(worker2);

    // 3rd call: reuses the exact same worker without re-probing.
    let (out3, caller3) =
        pool.dispatch_or_inline_with_cpus(WorkerJob::GenerateEcdsa, || 3usize, probe_multi_core);
    assert!(matches!(out3, WorkerOutput::Ecdsa(Ok(_))));
    assert_eq!(caller3, 3);
    assert_eq!(probes.load(Ordering::Relaxed), 1);
    let worker3 = pool
        .worker
        .get()
        .and_then(Option::as_ref)
        .expect("third composite call must reuse worker");
    assert!(std::ptr::eq(worker2_ptr, std::ptr::from_ref(worker3)));
}

#[test]
fn single_core_host_falls_back_inline_without_spawning_worker() {
    let pool = WorkerPool::new();
    let (out1, _) = pool.dispatch_or_inline_with_cpus(WorkerJob::GenerateEcdsa, || (), || 1);
    assert!(matches!(out1, WorkerOutput::Ecdsa(Ok(_))));
    assert!(pool.worker.get().is_none());

    let (out2, _) = pool.dispatch_or_inline_with_cpus(WorkerJob::GenerateEcdsa, || (), || 1);
    assert!(matches!(out2, WorkerOutput::Ecdsa(Ok(_))));
    assert!(
        matches!(pool.worker.get(), Some(None)),
        "single-core host must record None and stay inline"
    );
}

#[test]
fn host_dispatch_gates_first_call_and_initializes_on_second_call() {
    let pool = WorkerPool::new();
    let (out1, _) = pool.dispatch_or_inline(WorkerJob::GenerateEcdsa, || ());
    assert!(matches!(out1, WorkerOutput::Ecdsa(Ok(_))));
    assert!(pool.worker.get().is_none());

    let (out2, _) = pool.dispatch_or_inline(WorkerJob::GenerateEcdsa, || ());
    assert!(matches!(out2, WorkerOutput::Ecdsa(Ok(_))));
    let cpus = thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1);
    if cpus > 1 {
        assert!(pool.worker.get().and_then(Option::as_ref).is_some());
    } else {
        assert!(matches!(pool.worker.get(), Some(None)));
    }
}
