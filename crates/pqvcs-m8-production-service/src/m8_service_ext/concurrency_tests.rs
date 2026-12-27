#![cfg(test)]

//! Deterministic barrier concurrency regression tests and mixed-load
//! multi-threaded benchmark for `ControlPlaneService`, `LifecycleExitHandler`,
//! and `ProductionMutationGate`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

use super::super::{ProductionMutationGate, RecoveryCoordinator};
use super::concurrency_harness::{
    fixture_scope, fixture_scope_n, run_with_timeout, signed_policy_request,
    test_operator_bindings, test_ops_adapter, ConcurrencyStore, HookedCoverage, NoopHandler,
};
use super::w3_life_exit::LifecycleExitHandler;
use pqvcs_hosted_net::{
    HostedRequest, HostedScope as WireScope, PeerRole, ServiceHandler, TransportError,
};
use pqvcs_hosted_service::admission::{ControlCredential, FixtureControlDomain};
use pqvcs_hosted_service::ingress::{
    with_control_plane_scope_admission, ControlPlaneAdmissionContext,
};
use pqvcs_hosted_service::{
    encode_archive_payload, payload, ControlPlaneOperationsAudit, ControlPlaneService,
    ExpectedArchiveInventory,
};
use pqvcs_hosted_store::transaction::TransactionCoordinator;
use pqvcs_server_foundation::rec_codec::{put_b, put_n};
use pqvcs_server_foundation::time::TimeIntervalMs;
use pqvcs_server_hosted::hosted_archive::ProofSetInput;

#[test]
fn control_plane_admission_and_reads_complete_while_mutation_blocked() {
    let (core_scope, wire, scope_digest, key, preview) = fixture_scope();
    let store = ConcurrencyStore::default();
    let coverage = HookedCoverage::new();
    let control_plane = Arc::new(ControlPlaneService::open(store.clone()).unwrap());
    control_plane
        .install_transaction_coordinator(
            store,
            coverage.clone(),
            ControlPlaneOperationsAudit::new(scope_digest, 1_500).unwrap(),
        )
        .unwrap();

    // Bootstrap enroll + initial policy publish (v0).
    let enroll_resp = control_plane
        .enroll_bootstrap("alice", b"req-enroll".to_vec(), &preview, &["alice"])
        .unwrap();
    assert_eq!(enroll_resp.outcome, "host-accepted");
    let (policy_v0, v0_digest) =
        signed_policy_request(&core_scope, &wire, &key, b"req-pol-0", 0, None);
    let pol0_resp = control_plane
        .handle_authenticated(PeerRole::Client, "alice", policy_v0)
        .unwrap();
    assert_eq!(pol0_resp.outcome, "host-accepted");

    // Arm barrier so policy v1 blocks inside TransactionCoordinator::execute.
    let (entered_rx, release_tx) = coverage.arm_barrier();
    let (policy_v1, _) =
        signed_policy_request(&core_scope, &wire, &key, b"req-pol-1", 1, Some(v0_digest));
    let cp_mut = Arc::clone(&control_plane);
    let mutator = thread::spawn(move || {
        cp_mut
            .handle_authenticated(PeerRole::Client, "alice", policy_v1)
            .unwrap()
    });

    entered_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("mutator must reach TransactionCoverage barrier");

    // While policy v1 is blocked inside execute, admission checks, audit_chains,
    // policy-fetch, and read-only review R_LIST must all complete immediately!
    let cp_read = Arc::clone(&control_plane);
    let wire_read = wire.clone();
    let core_read = core_scope;
    let read_result = run_with_timeout(Duration::from_millis(500), move || {
        let configured = BTreeMap::from([(wire_read.clone(), core_read)]);
        let revoked = BTreeSet::new();
        let ctx = ControlPlaneAdmissionContext {
            configured_scopes: &configured,
            credential: ControlCredential::IsolatedFixture(
                FixtureControlDomain::new([9; 16]).unwrap(),
            ),
            tenant_id: [1; 16],
            terms_revision: 1,
            terms_digest: Some([5; 48]),
            build_digest: None,
            trusted_time: Some(TimeIntervalMs::new(1_000, 1_010).unwrap()),
            revoked_signer_keys: &revoked,
        };
        with_control_plane_scope_admission(&cp_read, &ctx, &wire_read, |view| {
            assert_eq!(view.core_scope.team_id, [1; 16]);
            Ok(())
        })
        .expect("admission check must succeed while mutation blocked");

        let (_scopes, enrolled) = cp_read.admission_state().expect("admission_state");
        assert!(enrolled.contains_key(&wire_read));

        let chains = cp_read.audit_chains().expect("audit_chains");
        assert_eq!(chains.get(&scope_digest).map(|c| c.event_count()), Some(2));

        let review_list_req = HostedRequest {
            scope: wire_read.clone(),
            operation: "review".to_owned(),
            request_id: b"req-rlist-1".to_vec(),
            expected_revision: 0,
            payload: payload::list(&wire_read, 0, false, 0, 10),
        };
        let review_resp = cp_read
            .handle_authenticated(PeerRole::Client, "alice", review_list_req)
            .expect("review list");
        assert_eq!(review_resp.outcome, "host-accepted");

        let fetch_req = HostedRequest {
            scope: wire_read,
            operation: "policy-fetch".to_owned(),
            request_id: b"req-fetch-0".to_vec(),
            expected_revision: 0,
            payload: Vec::new(),
        };
        let fetch_resp = cp_read
            .handle_authenticated(PeerRole::Client, "alice", fetch_req)
            .expect("policy fetch");
        assert_eq!(fetch_resp.outcome, "host-accepted");
        fetch_resp.result
    });

    // Always release barrier so mutator thread cleanly exits even on failure.
    let _ = release_tx.send(());
    let mut_resp = mutator.join().expect("mutator join");
    let pre_commit_policy = read_result.expect("reads must complete before barrier release");
    assert_eq!(mut_resp.outcome, "host-accepted");
    assert!(
        pre_commit_policy.windows(9).any(|w| w == b"policy-v0"),
        "pre-commit policy-fetch must serve v0"
    );

    // Immediately after mutator returns, published snapshot MUST reflect v1 (no stale reads).
    let post_fetch = control_plane
        .handle_authenticated(
            PeerRole::Client,
            "alice",
            HostedRequest {
                scope: wire,
                operation: "policy-fetch".to_owned(),
                request_id: b"req-fetch-1".to_vec(),
                expected_revision: 0,
                payload: Vec::new(),
            },
        )
        .unwrap();
    assert_eq!(post_fetch.outcome, "host-accepted");
    assert!(
        post_fetch.result.windows(9).any(|w| w == b"policy-v1"),
        "post-commit policy-fetch must immediately serve v1"
    );
    assert_ne!(pre_commit_policy, post_fetch.result);
    let post_chains = control_plane.audit_chains().unwrap();
    assert_eq!(
        post_chains.get(&scope_digest).map(|c| c.event_count()),
        Some(3)
    );
}

#[test]
fn lifecycle_downloads_run_concurrently_during_mutation() {
    let (core_scope, wire, scope_digest, _key, preview) = fixture_scope();
    let cp_store = ConcurrencyStore::default();
    let control_plane = Arc::new(ControlPlaneService::open(cp_store.clone()).unwrap());
    control_plane
        .install_transaction_coordinator(
            cp_store,
            HookedCoverage::new(),
            ControlPlaneOperationsAudit::new(scope_digest, 1_500).unwrap(),
        )
        .unwrap();
    assert_eq!(
        control_plane
            .enroll_bootstrap("alice", b"req-enroll-lc".to_vec(), &preview, &["alice"])
            .unwrap()
            .outcome,
        "host-accepted"
    );

    let lc_store = ConcurrencyStore::default();
    let lc_coverage = HookedCoverage::new();
    let configured = BTreeMap::from([(wire.clone(), core_scope)]);
    let trusted_time = TimeIntervalMs::new(1_000, 1_010).unwrap();
    let handler = Arc::new(LifecycleExitHandler::with_store(
        Arc::clone(&control_plane),
        lc_store.clone(),
        configured,
        trusted_time,
    ));
    handler
        .install_transaction_coordinator(
            lc_store,
            lc_coverage.clone(),
            ControlPlaneOperationsAudit::new(scope_digest, 1_500).unwrap(),
        )
        .unwrap();

    // Warm up trusted time high-water and cached_service with a quick download check.
    let warmup_download = HostedRequest {
        scope: wire.clone(),
        operation: "download".to_owned(),
        request_id: b"req-dl-warm".to_vec(),
        expected_revision: 0,
        payload: b"missing-export-id".to_vec(),
    };
    let warm_resp = handler
        .handle_authenticated(PeerRole::Client, "alice", warmup_download)
        .unwrap();
    assert_eq!(warm_resp.outcome, "host-incomplete");

    // Arm barrier on lifecycle mutation ("purge" as Operator), which commits through
    // TransactionCoordinator::execute.
    let (entered_rx, release_tx) = lc_coverage.arm_barrier();
    let purge_req = HostedRequest {
        scope: wire.clone(),
        operation: "purge".to_owned(),
        request_id: b"req-purge-1".to_vec(),
        expected_revision: 0,
        payload: Vec::new(),
    };
    let h_mut = Arc::clone(&handler);
    let mutator = thread::spawn(move || {
        h_mut
            .handle_authenticated(PeerRole::Operator, "ops-admin", purge_req)
            .unwrap()
    });

    entered_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("lifecycle mutator must reach TransactionCoverage barrier");

    // While purge is blocked in execute, two concurrent downloads must both complete
    // before the barrier is released!
    let h_dl1 = Arc::clone(&handler);
    let h_dl2 = Arc::clone(&handler);
    let w1 = wire.clone();
    let w2 = wire;
    let dl_result = run_with_timeout(Duration::from_millis(500), move || {
        let t1 = thread::spawn(move || {
            h_dl1
                .handle_authenticated(
                    PeerRole::Client,
                    "alice",
                    HostedRequest {
                        scope: w1,
                        operation: "download".to_owned(),
                        request_id: b"req-dl-1".to_vec(),
                        expected_revision: 0,
                        payload: b"missing-export-id".to_vec(),
                    },
                )
                .unwrap()
        });
        let t2 = thread::spawn(move || {
            h_dl2
                .handle_authenticated(
                    PeerRole::Client,
                    "alice",
                    HostedRequest {
                        scope: w2,
                        operation: "download".to_owned(),
                        request_id: b"req-dl-2".to_vec(),
                        expected_revision: 0,
                        payload: b"missing-export-id".to_vec(),
                    },
                )
                .unwrap()
        });
        (t1.join().unwrap(), t2.join().unwrap())
    });

    let _ = release_tx.send(());
    let mut_resp = mutator.join().expect("mutator join");
    let (r1, r2) = dl_result.expect("concurrent downloads must complete before barrier release");
    assert_eq!(r1.outcome, "host-incomplete");
    assert_eq!(r2.outcome, "host-incomplete");
    assert_eq!(mut_resp.outcome, "host-accepted");
}

#[test]
fn production_mutation_gate_releases_coordinates_and_operations_during_io() {
    let (_core_scope, wire, scope_digest, _key, _preview) = fixture_scope();
    let store = ConcurrencyStore::default();
    let coverage = HookedCoverage::new();
    let coordinator = TransactionCoordinator::new(store, coverage.clone());
    let ops = test_ops_adapter();
    let recovery = RecoveryCoordinator::new(scope_digest, [2; 48], [3; 48]).expect("recovery");
    let bindings = test_operator_bindings();
    let gate = Arc::new(ProductionMutationGate::new(
        NoopHandler,
        scope_digest,
        1_500,
        ops,
        bindings,
        recovery,
        Some(coordinator),
    ));

    let (entered_rx, release_tx) = coverage.arm_barrier();
    let mut_req = HostedRequest {
        scope: wire.clone(),
        operation: "archive".to_owned(),
        request_id: b"req-gate-arch-1".to_vec(),
        expected_revision: 0,
        payload: b"payload".to_vec(),
    };
    let gate_mut = Arc::clone(&gate);
    let mutator = thread::spawn(move || {
        gate_mut
            .handle_authenticated(PeerRole::Client, "alice", mut_req)
            .unwrap()
    });

    entered_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("mutation gate must reach TransactionCoverage barrier");

    let coords_free = gate.coordinates.try_lock().is_ok();
    let ops_free = gate.operations.try_lock().is_ok();
    let read_ok = run_with_timeout(Duration::from_millis(500), {
        let gate_read = Arc::clone(&gate);
        let w = wire;
        move || {
            gate_read
                .handle_authenticated(
                    PeerRole::Client,
                    "alice",
                    HostedRequest {
                        scope: w,
                        operation: "download".to_owned(),
                        request_id: b"req-gate-dl-1".to_vec(),
                        expected_revision: 0,
                        payload: Vec::new(),
                    },
                )
                .unwrap()
        }
    });

    let _ = release_tx.send(());
    let mut_resp = mutator.join().expect("mutator join");
    assert!(
        coords_free,
        "self.coordinates lock must NOT be held during coordinator.execute I/O"
    );
    assert!(
        ops_free,
        "self.operations lock must NOT be held during coordinator.execute I/O"
    );
    assert_eq!(read_ok.expect("read path").outcome, "host-accepted");
    assert_eq!(mut_resp.outcome, "host-accepted");
    assert_eq!(gate.coordinates.lock().unwrap().revision, 1);
}

fn percentile_us(sorted: &[u64], pct: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = (sorted.len().saturating_sub(1) * pct) / 100;
    sorted[idx]
}

/// Multi-threaded 8-worker mixed-load benchmark (50 ms commit delay) measuring
/// p50 latency, p99 latency, and read throughput across admission checks,
/// read-only review queries, and lifecycle downloads under active mutation load.
#[test]
#[ignore]
fn benchmark_mixed_read_write_concurrency() {
    let (core_scope, wire, scope_digest, key, preview) = fixture_scope();
    let cp_store = ConcurrencyStore::default();
    let cp_coverage = HookedCoverage::new();
    let control_plane = Arc::new(ControlPlaneService::open(cp_store.clone()).unwrap());
    control_plane
        .install_transaction_coordinator(
            cp_store,
            cp_coverage.clone(),
            ControlPlaneOperationsAudit::new(scope_digest, 1_500).unwrap(),
        )
        .unwrap();
    control_plane
        .enroll_bootstrap("alice", b"bench-enroll".to_vec(), &preview, &["alice"])
        .unwrap();

    let lc_store = ConcurrencyStore::default();
    let lc_coverage = HookedCoverage::new();
    let configured = BTreeMap::from([(wire.clone(), core_scope.clone())]);
    let trusted_time = TimeIntervalMs::new(1_000, 1_010).unwrap();
    let lifecycle = Arc::new(LifecycleExitHandler::with_store(
        Arc::clone(&control_plane),
        lc_store.clone(),
        configured.clone(),
        trusted_time,
    ));
    lifecycle
        .install_transaction_coordinator(
            lc_store,
            lc_coverage.clone(),
            ControlPlaneOperationsAudit::new(scope_digest, 1_500).unwrap(),
        )
        .unwrap();
    // Warm up trusted time and cached service.
    let _ = lifecycle
        .handle_authenticated(
            PeerRole::Client,
            "alice",
            HostedRequest {
                scope: wire.clone(),
                operation: "download".to_owned(),
                request_id: b"bench-dl-warm".to_vec(),
                expected_revision: 0,
                payload: b"missing-export".to_vec(),
            },
        )
        .unwrap();

    // Enable 50 ms commit delay on both control-plane and lifecycle coverage.
    cp_coverage.set_delay(Duration::from_millis(50));
    lc_coverage.set_delay(Duration::from_millis(50));

    let stop = Arc::new(AtomicBool::new(false));
    let mut_count = Arc::new(AtomicUsize::new(0));
    let bench_duration = Duration::from_millis(600);
    let start_barrier = Arc::new(Barrier::new(8));

    // Worker 0: continuous mutator (alternating control-plane policy-publish and lifecycle purge).
    let mut handles = Vec::new();
    {
        let cp = Arc::clone(&control_plane);
        let lc = Arc::clone(&lifecycle);
        let stop = Arc::clone(&stop);
        let mut_count = Arc::clone(&mut_count);
        let barrier = Arc::clone(&start_barrier);
        let core = core_scope;
        let w = wire.clone();
        handles.push(thread::spawn(move || {
            barrier.wait();
            let mut version = 0u64;
            let mut prev_digest: Option<[u8; 48]> = None;
            let mut purge_seq = 0u64;
            while !stop.load(Ordering::Relaxed) {
                let req_id = format!("bench-pol-{version}");
                let (req, digest) =
                    signed_policy_request(&core, &w, &key, req_id.as_bytes(), version, prev_digest);
                let resp = cp
                    .handle_authenticated(PeerRole::Client, "alice", req)
                    .unwrap();
                assert_eq!(resp.outcome, "host-accepted");
                prev_digest = Some(digest);
                version += 1;
                mut_count.fetch_add(1, Ordering::Relaxed);

                if stop.load(Ordering::Relaxed) {
                    break;
                }
                let purge_id = format!("bench-purge-{purge_seq}");
                let resp = lc
                    .handle_authenticated(
                        PeerRole::Operator,
                        "ops-admin",
                        HostedRequest {
                            scope: w.clone(),
                            operation: "purge".to_owned(),
                            request_id: purge_id.into_bytes(),
                            expected_revision: 0,
                            payload: Vec::new(),
                        },
                    )
                    .unwrap();
                assert_eq!(resp.outcome, "host-accepted");
                purge_seq += 1;
                mut_count.fetch_add(1, Ordering::Relaxed);
            }
            (Vec::<u64>::new(), Vec::<u64>::new(), Vec::<u64>::new())
        }));
    }

    // Workers 1..8 (7 reader threads): mixed admission, review R_LIST, and download.
    let seq = Arc::new(AtomicU64::new(0));
    for worker_id in 1..8usize {
        let cp = Arc::clone(&control_plane);
        let lc = Arc::clone(&lifecycle);
        let stop = Arc::clone(&stop);
        let barrier = Arc::clone(&start_barrier);
        let w = wire.clone();
        let cfg = configured.clone();
        let seq = Arc::clone(&seq);
        handles.push(thread::spawn(move || {
            let revoked = BTreeSet::new();
            let ctx = ControlPlaneAdmissionContext {
                configured_scopes: &cfg,
                credential: ControlCredential::IsolatedFixture(
                    FixtureControlDomain::new([9; 16]).unwrap(),
                ),
                tenant_id: [1; 16],
                terms_revision: 1,
                terms_digest: Some([5; 48]),
                build_digest: None,
                trusted_time: Some(TimeIntervalMs::new(1_000, 1_010).unwrap()),
                revoked_signer_keys: &revoked,
            };
            let review_payload = payload::list(&w, 0, false, 0, 10);
            let mut adm_lat = Vec::new();
            let mut rev_lat = Vec::new();
            let mut dl_lat = Vec::new();
            barrier.wait();
            let mut iter = worker_id;
            while !stop.load(Ordering::Relaxed) {
                match iter % 3 {
                    0 => {
                        let t0 = Instant::now();
                        with_control_plane_scope_admission(&cp, &ctx, &w, |_view| Ok(())).unwrap();
                        adm_lat.push(t0.elapsed().as_micros() as u64);
                    }
                    1 => {
                        let id = seq.fetch_add(1, Ordering::Relaxed);
                        let t0 = Instant::now();
                        let resp = cp
                            .handle_authenticated(
                                PeerRole::Client,
                                "alice",
                                HostedRequest {
                                    scope: w.clone(),
                                    operation: "review".to_owned(),
                                    request_id: format!("bench-rev-{id}").into_bytes(),
                                    expected_revision: 0,
                                    payload: review_payload.clone(),
                                },
                            )
                            .unwrap();
                        assert_eq!(resp.outcome, "host-accepted");
                        rev_lat.push(t0.elapsed().as_micros() as u64);
                    }
                    _ => {
                        let id = seq.fetch_add(1, Ordering::Relaxed);
                        let t0 = Instant::now();
                        let resp = lc
                            .handle_authenticated(
                                PeerRole::Client,
                                "alice",
                                HostedRequest {
                                    scope: w.clone(),
                                    operation: "download".to_owned(),
                                    request_id: format!("bench-dl-{id}").into_bytes(),
                                    expected_revision: 0,
                                    payload: b"missing-export".to_vec(),
                                },
                            )
                            .unwrap();
                        assert_eq!(resp.outcome, "host-incomplete");
                        dl_lat.push(t0.elapsed().as_micros() as u64);
                    }
                }
                iter += 1;
            }
            (adm_lat, rev_lat, dl_lat)
        }));
    }

    let t_start = Instant::now();
    thread::sleep(bench_duration);
    stop.store(true, Ordering::Relaxed);

    let mut all_adm = Vec::new();
    let mut all_rev = Vec::new();
    let mut all_dl = Vec::new();
    for handle in handles {
        let (a, r, d) = handle.join().unwrap();
        all_adm.extend(a);
        all_rev.extend(r);
        all_dl.extend(d);
    }
    let elapsed_secs = t_start.elapsed().as_secs_f64();
    let mut all_reads = Vec::with_capacity(all_adm.len() + all_rev.len() + all_dl.len());
    all_reads.extend_from_slice(&all_adm);
    all_reads.extend_from_slice(&all_rev);
    all_reads.extend_from_slice(&all_dl);
    all_adm.sort_unstable();
    all_rev.sort_unstable();
    all_dl.sort_unstable();
    all_reads.sort_unstable();

    let total_reads = all_reads.len();
    let throughput = (total_reads as f64) / elapsed_secs;
    println!(
        "BENCHMARK_SUMMARY elapsed_s={:.3} mutations={} total_reads={} read_throughput_ops_s={:.1}",
        elapsed_secs,
        mut_count.load(Ordering::Relaxed),
        total_reads,
        throughput
    );
    println!(
        "  overall_reads: count={} p50_us={} p99_us={}",
        all_reads.len(),
        percentile_us(&all_reads, 50),
        percentile_us(&all_reads, 99),
    );
    println!(
        "  admission:     count={} p50_us={} p99_us={}",
        all_adm.len(),
        percentile_us(&all_adm, 50),
        percentile_us(&all_adm, 99),
    );
    println!(
        "  review_read:   count={} p50_us={} p99_us={}",
        all_rev.len(),
        percentile_us(&all_rev, 50),
        percentile_us(&all_rev, 99),
    );
    println!(
        "  download:      count={} p50_us={} p99_us={}",
        all_dl.len(),
        percentile_us(&all_dl, 50),
        percentile_us(&all_dl, 99),
    );
}

fn encode_export_ids(ids: &[[u8; 48]]) -> Vec<u8> {
    let mut out = Vec::new();
    put_n(&mut out, ids.len()).expect("encode export count");
    for id in ids {
        put_b(&mut out, id).expect("encode proof id");
    }
    out
}

fn synthetic_archive_payload(scope: &pqvcs_wire::hosted_enrollment::HostedScope) -> Vec<u8> {
    let input = ProofSetInput {
        scope: scope.clone(),
        target: scope.target.clone(),
        proof_name: "proof.bin".to_owned(),
        proof_bytes: b"synthetic-proof-bytes".to_vec(),
        objects: Vec::new(),
        evaluation_time_ms: Some(1_005),
        object_roots: Vec::new(),
    };
    let expected = ExpectedArchiveInventory {
        objects: Vec::new(),
        aggregate_bytes: 0,
    };
    encode_archive_payload(&input, &expected).expect("encode archive payload")
}

fn lifecycle_req(scope: &WireScope, op: &str, id: &[u8], payload: Vec<u8>) -> HostedRequest {
    HostedRequest {
        scope: scope.clone(),
        operation: op.to_owned(),
        request_id: id.to_vec(),
        expected_revision: 0,
        payload,
    }
}

#[test]
fn lifecycle_mutations_outcomes_and_audit_chains_regression() {
    let (core_scope, wire, scope_digest, key, preview) = fixture_scope();
    let (other_core, other_wire, _, _) = fixture_scope_n(99, &key);

    let cp_store = ConcurrencyStore::default();
    let control_plane = Arc::new(ControlPlaneService::open(cp_store.clone()).unwrap());
    control_plane
        .install_transaction_coordinator(
            cp_store,
            HookedCoverage::new(),
            ControlPlaneOperationsAudit::new(scope_digest, 1_500).unwrap(),
        )
        .unwrap();
    assert_eq!(
        control_plane
            .enroll_bootstrap("alice", b"req-reg-enroll".to_vec(), &preview, &["alice"])
            .unwrap()
            .outcome,
        "host-accepted"
    );

    let lc_store = ConcurrencyStore::default();
    let trusted_time = TimeIntervalMs::new(1_000, 1_010).unwrap();
    let handler = LifecycleExitHandler::with_store(
        Arc::clone(&control_plane),
        lc_store.clone(),
        BTreeMap::from([(wire.clone(), core_scope.clone())]),
        trusted_time,
    );
    handler
        .install_transaction_coordinator(
            lc_store,
            HookedCoverage::new(),
            ControlPlaneOperationsAudit::new(scope_digest, 1_500).unwrap(),
        )
        .unwrap();

    // Archive scope mismatch -> host-deny-scope; matching archive/export -> host-incomplete.
    let mismatch = handler
        .handle_authenticated(
            PeerRole::Client,
            "alice",
            lifecycle_req(
                &wire,
                "archive",
                b"req-reg-arch-mismatch",
                synthetic_archive_payload(&other_core),
            ),
        )
        .expect("archive mismatch");
    assert_eq!(mismatch.outcome, "host-deny-scope");
    assert!(mismatch.result.is_empty());

    let arch_err = handler
        .handle_authenticated(
            PeerRole::Client,
            "alice",
            lifecycle_req(
                &wire,
                "archive",
                b"req-reg-arch-1",
                synthetic_archive_payload(&core_scope),
            ),
        )
        .expect_err("synthetic proof bytes reach verifier after scope admission");
    assert!(matches!(
        arch_err,
        TransportError::Rejected(ref msg) if msg.contains("ERR_PCC_SCHEMA_UNSUPPORTED")
    ));

    let exp = handler
        .handle_authenticated(
            PeerRole::Client,
            "alice",
            lifecycle_req(
                &wire,
                "export",
                b"req-reg-exp-1",
                encode_export_ids(&[[7u8; 48]]),
            ),
        )
        .expect("export");
    assert_eq!(exp.outcome, "host-incomplete");

    // Cancel and operator purge commit and append inline audit chain events.
    let cancel = handler
        .handle_authenticated(
            PeerRole::Client,
            "alice",
            lifecycle_req(&wire, "cancel", b"req-reg-cancel-1", Vec::new()),
        )
        .expect("cancel");
    assert_eq!(cancel.outcome, "host-accepted");
    assert!(!cancel.result.is_empty());

    assert!(matches!(
        handler.handle_authenticated(
            PeerRole::Client,
            "alice",
            lifecycle_req(&wire, "purge", b"req-reg-purge-denied", Vec::new()),
        ),
        Err(TransportError::ScopeDenied)
    ));

    let purge = handler
        .handle_authenticated(
            PeerRole::Operator,
            "ops-admin",
            lifecycle_req(&wire, "purge", b"req-reg-purge-1", Vec::new()),
        )
        .expect("operator purge");
    assert_eq!(purge.outcome, "host-accepted");
    assert!(!purge.result.is_empty());

    let chains = handler.audit_chains().expect("audit chains");
    assert_eq!(chains.get(&scope_digest).map(|c| c.event_count()), Some(2));

    // Error variants: UnknownFrame, MalformedFrame("requestID"), ScopeDenied.
    assert!(matches!(
        handler.handle_authenticated(
            PeerRole::Client,
            "alice",
            lifecycle_req(&wire, "bogus-op", b"req-reg-unknown", Vec::new()),
        ),
        Err(TransportError::UnknownFrame)
    ));
    assert!(matches!(
        handler.handle_authenticated(
            PeerRole::Client,
            "alice",
            lifecycle_req(&wire, "cancel", b"", Vec::new()),
        ),
        Err(TransportError::MalformedFrame("requestID"))
    ));
    assert!(matches!(
        handler.handle_authenticated(
            PeerRole::Operator,
            "ops-admin",
            lifecycle_req(&other_wire, "purge", b"req-reg-unenrolled", Vec::new()),
        ),
        Err(TransportError::ScopeDenied)
    ));

    // Replayed-only scope fallback works for cancel and purge when configured_scopes is empty.
    let replay_handler = LifecycleExitHandler::with_store(
        Arc::clone(&control_plane),
        ConcurrencyStore::default(),
        BTreeMap::new(),
        trusted_time,
    );
    assert_eq!(
        replay_handler
            .handle_authenticated(
                PeerRole::Client,
                "alice",
                lifecycle_req(&wire, "cancel", b"req-replay-cancel", Vec::new()),
            )
            .expect("replayed cancel")
            .outcome,
        "host-accepted"
    );
    assert_eq!(
        replay_handler
            .handle_authenticated(
                PeerRole::Operator,
                "ops-admin",
                lifecycle_req(&wire, "purge", b"req-replay-purge", Vec::new()),
            )
            .expect("replayed purge")
            .outcome,
        "host-accepted"
    );

    // configured_scopes takes precedence over replayed scope when both exist.
    let mut override_core = core_scope.clone();
    override_core.repository.format = 99;
    let override_handler = LifecycleExitHandler::with_store(
        Arc::clone(&control_plane),
        ConcurrencyStore::default(),
        BTreeMap::from([(wire.clone(), override_core)]),
        trusted_time,
    );
    let override_resp = override_handler
        .handle_authenticated(
            PeerRole::Client,
            "alice",
            lifecycle_req(
                &wire,
                "archive",
                b"req-override-arch",
                synthetic_archive_payload(&core_scope),
            ),
        )
        .expect("override precedence");
    assert_eq!(override_resp.outcome, "host-deny-scope");
}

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
