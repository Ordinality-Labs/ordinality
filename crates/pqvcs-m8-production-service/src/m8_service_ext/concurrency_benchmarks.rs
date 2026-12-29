#![cfg(test)]

//! Multi-tenant scaling and cross-scope mutation concurrency benchmarks.

use std::collections::BTreeMap;
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use super::super::RecoveryCoordinator;
use super::concurrency_harness::{
    fixture_scope, fixture_scope_n, signed_policy_request, test_operator_bindings,
    test_ops_adapter, ConcurrencyStore, HookedCoverage, NoopHandler,
};
use super::concurrency_tests::{
    encode_export_ids, lifecycle_req, percentile_us, synthetic_archive_payload,
};
use super::w3_life_exit::LifecycleExitHandler;
use crate::ProductionMutationGate;
use pqvcs_hosted_net::{HostedRequest, PeerRole, ServiceHandler};
use pqvcs_hosted_service::{ControlPlaneOperationsAudit, ControlPlaneService};
use pqvcs_hosted_store::transaction::TransactionCoordinator;
use pqvcs_server_foundation::time::TimeIntervalMs;

fn run_multi_tenant_scaling_case(
    tenant_count: u32,
    policies_per_tenant: u64,
    iterations: u64,
) -> (u64, u64, u64, u64, u64) {
    let (primary_core, primary_wire, primary_digest, key, primary_preview) = fixture_scope();
    let cp_store = ConcurrencyStore::default();
    let control_plane = Arc::new(ControlPlaneService::open(cp_store.clone()).unwrap());
    control_plane
        .install_transaction_coordinator(
            cp_store,
            HookedCoverage::new(),
            ControlPlaneOperationsAudit::new(primary_digest, 1_500).unwrap(),
        )
        .unwrap();
    control_plane
        .enroll_bootstrap(
            "alice",
            b"mt-enroll-0".to_vec(),
            &primary_preview,
            &["alice"],
        )
        .unwrap();

    let mut configured = BTreeMap::from([(primary_wire.clone(), primary_core.clone())]);
    for idx in 1..tenant_count {
        let (core, wire, _, preview) = fixture_scope_n(idx, &key);
        control_plane
            .enroll_bootstrap(
                "alice",
                format!("mt-enroll-{idx}").into_bytes(),
                &preview,
                &["alice"],
            )
            .unwrap();
        let mut prev_digest: Option<[u8; 48]> = None;
        for ver in 0..policies_per_tenant {
            let req_id = format!("mt-pol-{idx}-{ver}");
            let (req, digest) =
                signed_policy_request(&core, &wire, &key, req_id.as_bytes(), ver, prev_digest);
            assert_eq!(
                control_plane
                    .handle_authenticated(PeerRole::Client, "alice", req)
                    .unwrap()
                    .outcome,
                "host-accepted"
            );
            prev_digest = Some(digest);
        }
        configured.insert(wire, core);
    }

    let handler = LifecycleExitHandler::with_store(
        Arc::clone(&control_plane),
        ConcurrencyStore::default(),
        configured,
        TimeIntervalMs::new(1_000, 1_010).unwrap(),
    );
    let arch_payload = synthetic_archive_payload(&primary_core);
    let exp_payload = encode_export_ids(&[[7u8; 48]]);

    let mut samples = [Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new()];
    for _ in 0..iterations {
        let t0 = Instant::now();
        let _ = control_plane.admission_state().unwrap();
        samples[0].push(t0.elapsed().as_nanos() as u64);
    }
    for i in 0..iterations {
        for (slot, (role, actor, op, payload)) in [
            (PeerRole::Client, "alice", "archive", arch_payload.clone()),
            (PeerRole::Client, "alice", "export", exp_payload.clone()),
            (PeerRole::Client, "alice", "cancel", Vec::new()),
            (PeerRole::Operator, "ops-admin", "purge", Vec::new()),
        ]
        .into_iter()
        .enumerate()
        {
            let id = format!("mt-{op}-{i}");
            let t0 = Instant::now();
            let res = handler.handle_authenticated(
                role,
                actor,
                lifecycle_req(&primary_wire, op, id.as_bytes(), payload),
            );
            if op != "archive" {
                res.unwrap();
            }
            samples[slot + 1].push(t0.elapsed().as_nanos() as u64);
        }
    }
    for s in &mut samples {
        s.sort_unstable();
    }
    (
        percentile_us(&samples[0], 50),
        percentile_us(&samples[1], 50),
        percentile_us(&samples[2], 50),
        percentile_us(&samples[3], 50),
        percentile_us(&samples[4], 50),
    )
}

/// Multi-tenant scaling benchmark comparing `admission_state()` deep-clone
/// baseline against `LifecycleExitHandler` mutations (`archive`, `export`,
/// `cancel`, `purge`) as enrolled scopes and audit history grow from N=1 to N=64.
#[test]
#[ignore]
fn benchmark_lifecycle_mutation_multi_tenant_scaling() {
    let (adm_1, arch_1, exp_1, cancel_1, purge_1) = run_multi_tenant_scaling_case(1, 0, 50);
    let (adm_64, arch_64, exp_64, cancel_64, purge_64) = run_multi_tenant_scaling_case(64, 4, 50);

    println!(
        "MULTI_TENANT_BENCHMARK tenants=1  p50_ns: admission_state={} archive={} export={} cancel={} purge={}",
        adm_1, arch_1, exp_1, cancel_1, purge_1
    );
    println!(
        "MULTI_TENANT_BENCHMARK tenants=64 p50_ns: admission_state={} archive={} export={} cancel={} purge={}",
        adm_64, arch_64, exp_64, cancel_64, purge_64
    );
    println!(
        "MULTI_TENANT_BENCHMARK scale_64x_ratio: admission_state={:.2}x archive={:.2}x export={:.2}x cancel={:.2}x purge={:.2}x",
        adm_64 as f64 / adm_1.max(1) as f64,
        arch_64 as f64 / arch_1.max(1) as f64,
        exp_64 as f64 / exp_1.max(1) as f64,
        cancel_64 as f64 / cancel_1.max(1) as f64,
        purge_64 as f64 / purge_1.max(1) as f64,
    );
}

fn run_cross_scope_mutation_case(
    concurrent_scopes: usize,
    mutations_per_scope: usize,
    io_delay: Duration,
    global_lock_baseline: bool,
) -> (f64, f64, f64) {
    let (primary_core, primary_wire, primary_digest, key, _preview) = fixture_scope();
    let mut configured = BTreeMap::from([(primary_wire.clone(), primary_core)]);
    let mut wires = vec![primary_wire];
    for idx in 1..concurrent_scopes {
        let (core, wire, _, _) = fixture_scope_n(idx as u32, &key);
        configured.insert(wire.clone(), core);
        wires.push(wire);
    }

    let store = ConcurrencyStore::default();
    let coverage = HookedCoverage::new();
    coverage.set_delay(io_delay);
    let coordinator = TransactionCoordinator::new(store, coverage);
    let ops = test_ops_adapter();
    let recovery = RecoveryCoordinator::new(primary_digest, [2; 48], [3; 48]).expect("recovery");
    let gate = Arc::new(
        ProductionMutationGate::new(
            NoopHandler,
            primary_digest,
            1_500,
            ops,
            test_operator_bindings(),
            recovery,
            Some(coordinator),
        )
        .with_configured_scopes(&configured)
        .expect("configured scopes"),
    );

    let global_lock = global_lock_baseline.then(|| Arc::new(Mutex::new(())));
    let start_barrier = Arc::new(Barrier::new(concurrent_scopes));
    let mut handles = Vec::with_capacity(concurrent_scopes);
    let wall_start = Instant::now();

    for (scope_idx, wire) in wires.into_iter().enumerate() {
        let gate = Arc::clone(&gate);
        let barrier = Arc::clone(&start_barrier);
        let global_lock = global_lock.clone();
        handles.push(thread::spawn(move || {
            barrier.wait();
            let mut latencies_us = Vec::with_capacity(mutations_per_scope);
            for iter in 0..mutations_per_scope {
                let req = HostedRequest {
                    scope: wire.clone(),
                    operation: "archive".to_owned(),
                    request_id: format!("bench-s{scope_idx}-i{iter}").into_bytes(),
                    expected_revision: 0,
                    payload: format!("payload-{scope_idx}-{iter}").into_bytes(),
                };
                let t0 = Instant::now();
                let resp = if let Some(lock) = &global_lock {
                    let _guard = lock.lock().unwrap();
                    gate.handle_authenticated(PeerRole::Client, "alice", req)
                        .expect("baseline mutation")
                } else {
                    gate.handle_authenticated(PeerRole::Client, "alice", req)
                        .expect("per-scope mutation")
                };
                assert_eq!(resp.outcome, "host-accepted");
                latencies_us.push(t0.elapsed().as_micros() as u64);
            }
            latencies_us
        }));
    }

    let mut all_latencies_us = Vec::with_capacity(concurrent_scopes * mutations_per_scope);
    for handle in handles {
        all_latencies_us.extend(handle.join().expect("worker join"));
    }
    let wall_secs = wall_start.elapsed().as_secs_f64();
    all_latencies_us.sort_unstable();
    let p50_ms = percentile_us(&all_latencies_us, 50) as f64 / 1000.0;
    let p99_ms = percentile_us(&all_latencies_us, 99) as f64 / 1000.0;
    let throughput = (concurrent_scopes * mutations_per_scope) as f64 / wall_secs;
    (p50_ms, p99_ms, throughput)
}

/// Before-and-after benchmark comparing serialized global coordinator locking
/// against per-scope locking under concurrent cross-scope mutations with
/// simulated 5 ms custody/Postgres commit latency across C = 1, 2, 4, 8 scopes.
#[test]
#[ignore]
fn benchmark_cross_scope_mutation_concurrency_before_and_after() {
    let io_delay = Duration::from_millis(5);
    let mutations_per_scope = 10;
    println!(
        "CROSS_SCOPE_BENCHMARK io_delay_ms={} mutations_per_scope={}",
        io_delay.as_millis(),
        mutations_per_scope
    );
    for concurrency in [1usize, 2, 4, 8] {
        let (before_p50, before_p99, before_tps) =
            run_cross_scope_mutation_case(concurrency, mutations_per_scope, io_delay, true);
        let (after_p50, after_p99, after_tps) =
            run_cross_scope_mutation_case(concurrency, mutations_per_scope, io_delay, false);
        println!(
            "CROSS_SCOPE_BENCHMARK C={concurrency} BEFORE(global_lock): p50={before_p50:.2}ms p99={before_p99:.2}ms tps={before_tps:.1}/s | AFTER(per_scope): p50={after_p50:.2}ms p99={after_p99:.2}ms tps={after_tps:.1}/s | speedup={:.2}x",
            after_tps / before_tps.max(0.001)
        );
    }
}
