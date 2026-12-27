//! Parity, lock-release, and 10,000+ entry scaling tests for incremental
//! lifecycle read-state delta publication in `LifecycleWorker` and
//! `LifecycleReadHandle`.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Instant;

use pqvcs_hosted_service::{
    ControlPlaneOperationsAudit, LifecycleReadHandle, LifecycleTransactionContext, LifecycleWorker,
};
use pqvcs_server_foundation::time::TimeIntervalMs;
use pqvcs_server_hosted_runtime::hosted_archive::{
    ArchiveReceipt, ExportReceipt, HostedArchiveDelta, HostedArchiveService,
};
use pqvcs_server_hosted_runtime::hosted_exit::TrustedServiceTime;
use pqvcs_server_hosted_runtime::hosted_scope::{
    HostOutcome, HostedCaller, HostedRequestId, HostedScopeService,
};
use pqvcs_server_proofs_change::change_proof::sha384;
use pqvcs_wire::hosted_enrollment::HostedScope;

use crate::support::exit_harness::{
    artifact_from, default_exit_client_grants, exit_fixture, EXIT_CANCEL_EXPORT_LONG, EXIT_NOW,
};
use crate::support::read_state_store::{AllowAllCoverage, SharedReadStateStore};
use crate::support::test_store::{expected, input, request};

fn interval(lo_ms: u64, hi_ms: u64) -> TrustedServiceTime {
    TrustedServiceTime::Known(TimeIntervalMs::new(lo_ms, hi_ms).unwrap())
}

fn open_tx_worker(
    store: SharedReadStateStore,
    compaction_interval: u64,
) -> LifecycleWorker<SharedReadStateStore> {
    let mut worker =
        LifecycleWorker::new(store.clone()).with_compaction_interval(compaction_interval);
    let audit = ControlPlaneOperationsAudit::new([7u8; 48], EXIT_NOW).unwrap();
    worker
        .install_transaction_coordinator(store, AllowAllCoverage, audit)
        .expect("install lifecycle transaction coordinator");
    worker
}

fn set_ctx(worker: &mut LifecycleWorker<SharedReadStateStore>, scope: &HostedScope, tag: &[u8]) {
    worker.set_transaction_context(LifecycleTransactionContext {
        actor: "alice".to_owned(),
        scope: scope.clone(),
        request_digest: sha384(tag),
    });
}

fn assert_handle_matches_fresh_hydration(
    read_handle: &LifecycleReadHandle<SharedReadStateStore>,
    store: &SharedReadStateStore,
    caller: HostedCaller,
    scope: &HostedScope,
    export_req: &HostedRequestId,
    now_ms: u64,
    scopes: &HostedScopeService,
) {
    let handle_outcome = read_handle
        .download_export_checked(caller, scope, export_req, interval(now_ms, now_ms), scopes)
        .unwrap();
    let mut fresh_worker = LifecycleWorker::new(store.clone());
    let hydrated_outcome = fresh_worker
        .download_export(caller, scope, export_req, now_ms, scopes)
        .unwrap();
    assert_eq!(
        handle_outcome, hydrated_outcome,
        "LifecycleReadHandle diverged from freshly hydrated HostedArchiveService at now_ms={now_ms}"
    );
}

#[test]
fn lifecycle_read_handle_parity_transactional_and_legacy_with_inert_retry_and_compaction() {
    for transactional in [true, false] {
        let fixture = exit_fixture(61, EXIT_CANCEL_EXPORT_LONG, default_exit_client_grants());
        let store = SharedReadStateStore::default();
        let mut worker = if transactional {
            open_tx_worker(store.clone(), 2)
        } else {
            LifecycleWorker::new(store.clone())
        };
        let read_handle = worker.read_handle();
        let proof_input = input(&fixture.scope);
        let expected_inv = expected(&proof_input);

        // 1. Retain proof set.
        if transactional {
            set_ctx(&mut worker, &fixture.scope, b"retain-1");
        }
        let HostOutcome::Accepted(archive_receipt) = worker
            .retain_proof_set_checked(
                fixture.client,
                &request("rs-retain-1"),
                &proof_input,
                interval(EXIT_NOW, EXIT_NOW),
                &fixture.scopes,
                &expected_inv,
            )
            .unwrap()
        else {
            panic!("expected retain_proof_set_checked to succeed");
        };
        let expiry = archive_receipt.expires_at_ms;

        // 2. Create export (triggers compaction on transactional path with interval=2).
        let exp_req = request("rs-export-1");
        if transactional {
            set_ctx(&mut worker, &fixture.scope, b"export-1");
        }
        let export = artifact_from(
            worker
                .create_export_checked(
                    fixture.client,
                    &exp_req,
                    &fixture.scope,
                    &[archive_receipt.proof_id],
                    interval(EXIT_NOW + 10, EXIT_NOW + 10),
                    &fixture.scopes,
                )
                .unwrap(),
        );

        // Verify parity immediately via incrementally updated read state.
        assert_handle_matches_fresh_hydration(
            &read_handle,
            &store,
            fixture.client,
            &fixture.scope,
            &exp_req,
            EXIT_NOW + 20,
            &fixture.scopes,
        );

        // 3. Repeat committed export request (InertRetry path) on a second worker
        // sharing the store, then verify read handle resynchronizes cleanly.
        if transactional {
            let mut peer = open_tx_worker(store.clone(), 2);
            let peer_handle = peer.read_handle();
            set_ctx(&mut peer, &fixture.scope, b"export-1");
            let retry_outcome = peer
                .create_export_checked(
                    fixture.client,
                    &exp_req,
                    &fixture.scope,
                    &[archive_receipt.proof_id],
                    interval(EXIT_NOW + 20, EXIT_NOW + 20),
                    &fixture.scopes,
                )
                .unwrap();
            assert!(matches!(
                retry_outcome,
                HostOutcome::Accepted(_) | HostOutcome::InertRetry(_)
            ));
            assert_handle_matches_fresh_hydration(
                &peer_handle,
                &store,
                fixture.client,
                &fixture.scope,
                &exp_req,
                EXIT_NOW + 25,
                &fixture.scopes,
            );
        }

        // 4. Cancel exports and verify before/at/after cutoff parity.
        if transactional {
            set_ctx(&mut worker, &fixture.scope, b"cancel-1");
        }
        let HostOutcome::Accepted(cancel_receipt) = worker
            .cancel_exports_checked(
                fixture.admin,
                &request("rs-cancel-1"),
                &fixture.scope,
                interval(EXIT_NOW + 30, EXIT_NOW + 30),
                &fixture.scopes,
            )
            .unwrap()
        else {
            panic!("expected cancel_exports_checked to succeed");
        };
        let cutoff = cancel_receipt.export_cutoff_ms;
        assert_handle_matches_fresh_hydration(
            &read_handle,
            &store,
            fixture.client,
            &fixture.scope,
            &exp_req,
            cutoff,
            &fixture.scopes,
        );
        assert_handle_matches_fresh_hydration(
            &read_handle,
            &store,
            fixture.client,
            &fixture.scope,
            &exp_req,
            cutoff + 1,
            &fixture.scopes,
        );

        // 5. Purge after expiry and verify deletion parity.
        let purge_time = (expiry + 10).max(cutoff + 10);
        if transactional {
            set_ctx(&mut worker, &fixture.scope, b"purge-1");
        }
        let HostOutcome::Accepted(report) = worker
            .run_purge_checked(
                &request("rs-purge-1"),
                &fixture.scope,
                interval(purge_time, purge_time),
            )
            .unwrap()
        else {
            panic!("expected run_purge_checked to succeed");
        };
        assert_eq!(report.purged_proof_ids, vec![archive_receipt.proof_id]);
        assert_eq!(report.purged_exports, 1);
        assert_handle_matches_fresh_hydration(
            &read_handle,
            &store,
            fixture.client,
            &fixture.scope,
            &exp_req,
            purge_time,
            &fixture.scopes,
        );
        let _ = export;
    }
}

#[test]
fn lifecycle_read_handle_releases_read_lock_before_store_read_export_package() {
    let fixture = exit_fixture(62, EXIT_CANCEL_EXPORT_LONG, default_exit_client_grants());
    let store = SharedReadStateStore::default();
    let mut worker = open_tx_worker(store.clone(), 256);
    let read_handle = worker.read_handle();
    let proof_input = input(&fixture.scope);
    let expected_inv = expected(&proof_input);

    set_ctx(&mut worker, &fixture.scope, b"lock-retain");
    let HostOutcome::Accepted(archive_receipt) = worker
        .retain_proof_set_checked(
            fixture.client,
            &request("lock-retain"),
            &proof_input,
            interval(EXIT_NOW, EXIT_NOW),
            &fixture.scopes,
            &expected_inv,
        )
        .unwrap()
    else {
        panic!("retain failed");
    };

    let exp_req = request("lock-export");
    set_ctx(&mut worker, &fixture.scope, b"lock-export");
    let export = artifact_from(
        worker
            .create_export_checked(
                fixture.client,
                &exp_req,
                &fixture.scope,
                &[archive_receipt.proof_id],
                interval(EXIT_NOW + 5, EXIT_NOW + 5),
                &fixture.scopes,
            )
            .unwrap(),
    );

    // Install a two-barrier hook inside `read_export_package`:
    // 1. Reader enters `read_export_package` and arrives at `enter_barrier`.
    // 2. Writer performs a full transactional commit (which acquires
    //    `published_service.write()` in `publish_deltas`).
    // 3. Writer arrives at `done_barrier` so reader finishes `read_export_package`.
    // If `download_export_checked` still held `published_service.read()` across
    // `read_export_package`, step 2 would deadlock!
    let enter_barrier = Arc::new(Barrier::new(2));
    let done_barrier = Arc::new(Barrier::new(2));
    let hook_enter = Arc::clone(&enter_barrier);
    let hook_done = Arc::clone(&done_barrier);
    store.set_read_export_hook(Some(Arc::new(move || {
        hook_enter.wait();
        hook_done.wait();
    })));

    let reader_scope = fixture.scope.clone();
    let reader_scopes = fixture.scopes.clone();
    let reader_client = fixture.client;
    let reader_req = exp_req.clone();
    let reader_handle = read_handle.clone();
    let reader_thread = thread::spawn(move || {
        reader_handle
            .download_export_checked(
                reader_client,
                &reader_scope,
                &reader_req,
                interval(EXIT_NOW + 10, EXIT_NOW + 10),
                &reader_scopes,
            )
            .unwrap()
    });

    // Wait until reader is inside `store.read_export_package`.
    enter_barrier.wait();

    // Execute a committed lifecycle mutation while reader is blocked in storage I/O.
    set_ctx(&mut worker, &fixture.scope, b"lock-noop-purge");
    let purge_outcome = worker
        .run_purge_checked(
            &request("lock-noop-purge"),
            &fixture.scope,
            interval(EXIT_NOW + 10, EXIT_NOW + 10),
        )
        .unwrap();
    assert!(matches!(purge_outcome, HostOutcome::Accepted(_)));

    // Release reader to finish verifying and returning the export blob.
    done_barrier.wait();
    store.set_read_export_hook(None);

    let downloaded = artifact_from(reader_thread.join().unwrap());
    assert_eq!(downloaded, export);

    // Also verify SHA-384 tamper rejection through LifecycleReadHandle.
    store.tamper_export_blob(&fixture.scope, export.receipt.export_digest);
    let tampered = read_handle
        .download_export_checked(
            fixture.client,
            &fixture.scope,
            &exp_req,
            interval(EXIT_NOW + 11, EXIT_NOW + 11),
            &fixture.scopes,
        )
        .unwrap();
    assert!(matches!(tampered, HostOutcome::Incomplete));
}

#[test]
fn lifecycle_benchmark_10k_entries_publish_and_concurrent_download_latency() {
    let fixture = exit_fixture(63, EXIT_CANCEL_EXPORT_LONG, default_exit_client_grants());
    let total_entries = 10_000_u64;

    // Seed a 10,000-entry HostedArchiveService with 1 active export.
    let mut seeded = HostedArchiveService::new();
    let make_id = |i: u64| {
        let mut id = [0u8; 48];
        id[..8].copy_from_slice(&i.to_be_bytes());
        id[8] = 0x5A;
        id
    };
    for i in 1..=total_entries {
        let proof_id = make_id(i);
        seeded
            .apply_delta(&HostedArchiveDelta::RetainStored {
                scope: fixture.scope.clone(),
                request_id: format!("seed-req-{i}").into_bytes(),
                input_digest: proof_id,
                package_digest: proof_id,
                package_len: 1024,
                intake_time_ms: EXIT_NOW,
                expires_at_ms: EXIT_NOW + 1_000_000 + i,
                receipt: ArchiveReceipt {
                    proof_id,
                    proof_digest: proof_id,
                    inventory_revision: i,
                    package_digest: proof_id,
                    expires_at_ms: EXIT_NOW + 1_000_000 + i,
                },
            })
            .unwrap();
    }
    let export_bytes = vec![0x42u8; 4096];
    let export_digest = sha384(&export_bytes);
    let exp_req = request("bench-10k-export");
    seeded
        .apply_delta(&HostedArchiveDelta::CreateExport {
            scope: fixture.scope.clone(),
            request_id: exp_req.as_bytes().to_vec(),
            input_digest: export_digest,
            receipt: ExportReceipt {
                export_revision: total_entries + 1,
                proof_ids: vec![make_id(1)],
                aggregate_bytes: export_bytes.len() as u64,
                object_count: 1,
                export_digest,
            },
        })
        .unwrap();

    // Measure baseline full HostedArchiveService::clone cost at 10,000 entries.
    let clone_samples = 20_u64;
    let clone_start = Instant::now();
    for _ in 0..clone_samples {
        let c = std::hint::black_box(seeded.clone());
        drop(c);
    }
    let baseline_clone_avg_us = clone_start.elapsed().as_micros() as f64 / clone_samples as f64;

    // Seed store with the 10,000-entry checkpoint + active export and verify
    // cold-start hydration through LifecycleReadHandle.
    let seeded_store = SharedReadStateStore::default();
    seeded_store.seed_checkpoint_and_export(&seeded, &fixture.scope, export_digest, export_bytes);
    let seeded_worker = LifecycleWorker::new(seeded_store).with_compaction_interval(0);
    let seeded_handle = seeded_worker.read_handle();
    let warm = seeded_handle
        .download_export_checked(
            fixture.client,
            &fixture.scope,
            &exp_req,
            interval(EXIT_NOW + 1, EXIT_NOW + 1),
            &fixture.scopes,
        )
        .unwrap();
    assert!(matches!(warm, HostOutcome::InertRetry(_)));

    // Benchmark steady-state transactional commits + concurrent downloads.
    let tx_store = SharedReadStateStore::default();
    let mut tx_worker = open_tx_worker(tx_store, 0);
    let proof_input = input(&fixture.scope);
    let expected_inv = expected(&proof_input);
    set_ctx(&mut tx_worker, &fixture.scope, b"tx-bench-retain");
    let HostOutcome::Accepted(ar) = tx_worker
        .retain_proof_set_checked(
            fixture.client,
            &request("tx-bench-retain"),
            &proof_input,
            interval(EXIT_NOW, EXIT_NOW),
            &fixture.scopes,
            &expected_inv,
        )
        .unwrap()
    else {
        panic!("tx retain failed");
    };
    let tx_exp_req = request("tx-bench-export");
    set_ctx(&mut tx_worker, &fixture.scope, b"tx-bench-export");
    let _ = artifact_from(
        tx_worker
            .create_export_checked(
                fixture.client,
                &tx_exp_req,
                &fixture.scope,
                &[ar.proof_id],
                interval(EXIT_NOW + 1, EXIT_NOW + 1),
                &fixture.scopes,
            )
            .unwrap(),
    );

    let tx_stop = Arc::new(AtomicBool::new(false));
    let tx_reader_stop = Arc::clone(&tx_stop);
    let tx_handle = tx_worker.read_handle();
    let tx_scope = fixture.scope.clone();
    let tx_scopes = fixture.scopes.clone();
    let tx_client = fixture.client;
    let tx_req = tx_exp_req.clone();
    let tx_dl_count = Arc::new(AtomicUsize::new(0));
    let tx_dl_count_r = Arc::clone(&tx_dl_count);

    let tx_reader = thread::spawn(move || {
        let mut latencies_us = Vec::with_capacity(512);
        while !tx_reader_stop.load(Ordering::Relaxed) {
            let t0 = Instant::now();
            let outcome = tx_handle
                .download_export_checked(
                    tx_client,
                    &tx_scope,
                    &tx_req,
                    interval(EXIT_NOW + 1, EXIT_NOW + 1),
                    &tx_scopes,
                )
                .unwrap();
            assert!(matches!(outcome, HostOutcome::InertRetry(_)));
            latencies_us.push(t0.elapsed().as_micros() as u64);
            tx_dl_count_r.fetch_add(1, Ordering::Relaxed);
        }
        latencies_us
    });

    while tx_dl_count.load(Ordering::Relaxed) == 0 {
        thread::yield_now();
    }

    let write_rounds = 50_u64;
    let write_start = Instant::now();
    for i in 0..write_rounds {
        let tag = format!("tx-bench-purge-{i}");
        set_ctx(&mut tx_worker, &fixture.scope, tag.as_bytes());
        let out = tx_worker
            .run_purge_checked(
                &request(&tag),
                &fixture.scope,
                interval(EXIT_NOW + 1, EXIT_NOW + 1),
            )
            .unwrap();
        assert!(matches!(out, HostOutcome::Accepted(_)));
    }
    let write_avg_us = write_start.elapsed().as_micros() as f64 / write_rounds as f64;

    tx_stop.store(true, Ordering::Relaxed);
    let mut dl_latencies = tx_reader.join().unwrap();
    dl_latencies.sort_unstable();
    let p50 = dl_latencies
        .get(dl_latencies.len() / 2)
        .copied()
        .unwrap_or(0);
    let p99 = dl_latencies
        .get(dl_latencies.len().saturating_mul(99) / 100)
        .copied()
        .unwrap_or(0);

    eprintln!(
        "BENCH lifecycle_10k: baseline_10k_full_clone_avg_us={baseline_clone_avg_us:.1} tx_steady_write_avg_us={write_avg_us:.1} concurrent_downloads={} dl_p50_us={p50} dl_p99_us={p99}",
        dl_latencies.len()
    );
    assert!(
        !dl_latencies.is_empty(),
        "expected concurrent downloads during active writes"
    );
}
