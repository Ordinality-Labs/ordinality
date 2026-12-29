//! Integration tests for bounded scoped-thread fan-out in `collect_operator_components`.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};

use pqvcs_hosted_net::tls::TlsOperatorClient;
use pqvcs_hosted_net::{
    CancellationToken, Deadline, HostedRequest, HostedResponse, HostedScope as WireHostedScope,
    OperatorClient, OperatorTransport, TransportError,
};
use pqvcs_hosted_service::operators::{
    collect_operator_components, OperatorEndpoint, OperatorExchangeError, OperatorNoteComponent,
    OperatorNoteSignature, OperatorWitnessChallenge, MAX_EXCHANGE_OPERATORS,
};
use pqvcs_server_foundation::time::TimeIntervalMs;

const ROSTER_DIGEST: [u8; 48] = [0x42; 48];

fn wire_scope() -> WireHostedScope {
    WireHostedScope::new([1; 16], [2; 16], [3; 16], [4; 16], "target").expect("wire scope")
}

fn sample_challenge() -> OperatorWitnessChallenge {
    OperatorWitnessChallenge {
        request_digest: [9; 48],
        roster_epoch: 0,
        roster_digest: ROSTER_DIGEST,
        note_text: b"origin\n1\ncm9vdA==\n".to_vec(),
        strict_head_count: 1,
        service_time: TimeIntervalMs::new(100, 110).expect("time"),
    }
}

fn sample_component(operator: [u8; 16]) -> OperatorNoteComponent {
    OperatorNoteComponent {
        operator,
        roster_epoch: 0,
        roster_digest: ROSTER_DIGEST,
        observed: TimeIntervalMs::new(100, 110).expect("time"),
        signatures: vec![OperatorNoteSignature {
            signer_label: format!("op-{}", operator[0]).into_bytes(),
            signature: vec![operator[0].max(1); 32],
        }],
        strict_items: vec![vec![7; 32]],
    }
}

fn operator_id(index: u8) -> [u8; 16] {
    [index; 16]
}

struct CountingTransport {
    component: OperatorNoteComponent,
    calls: Arc<AtomicUsize>,
}

impl OperatorTransport for CountingTransport {
    fn exchange_operator(
        &self,
        request: HostedRequest,
        _deadline: Deadline,
        _cancel: &CancellationToken,
    ) -> Result<HostedResponse, TransportError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        HostedResponse::accepted(
            request.request_id,
            self.component.encode_vec().expect("encode"),
        )
    }
}

struct DelayedTransport {
    component: OperatorNoteComponent,
    delay: Duration,
    in_flight: Arc<AtomicUsize>,
    peak_in_flight: Arc<AtomicUsize>,
}

impl OperatorTransport for DelayedTransport {
    fn exchange_operator(
        &self,
        request: HostedRequest,
        _deadline: Deadline,
        cancel: &CancellationToken,
    ) -> Result<HostedResponse, TransportError> {
        let current = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak_in_flight.fetch_max(current, Ordering::SeqCst);
        let start = Instant::now();
        while start.elapsed() < self.delay {
            if cancel.is_cancelled() {
                self.in_flight.fetch_sub(1, Ordering::SeqCst);
                return Err(TransportError::Cancelled);
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        self.in_flight.fetch_sub(1, Ordering::SeqCst);
        assert_eq!(request.operation, "witness-submit");
        let challenge = OperatorWitnessChallenge::decode_vec(&request.payload).expect("challenge");
        assert_eq!(challenge.roster_epoch, self.component.roster_epoch);
        assert_eq!(challenge.roster_digest, self.component.roster_digest);
        HostedResponse::accepted(
            request.request_id,
            self.component.encode_vec().expect("encode"),
        )
    }
}

struct FailingTransport {
    delay: Duration,
    error: TransportError,
}

impl OperatorTransport for FailingTransport {
    fn exchange_operator(
        &self,
        _request: HostedRequest,
        _deadline: Deadline,
        _cancel: &CancellationToken,
    ) -> Result<HostedResponse, TransportError> {
        if !self.delay.is_zero() {
            std::thread::sleep(self.delay);
        }
        Err(self.error.clone())
    }
}

struct CancelAwareSlowTransport {
    started: Arc<AtomicUsize>,
    saw_cancel: Arc<AtomicBool>,
    max_wait: Duration,
    barrier: Option<Arc<Barrier>>,
}

impl OperatorTransport for CancelAwareSlowTransport {
    fn exchange_operator(
        &self,
        _request: HostedRequest,
        _deadline: Deadline,
        cancel: &CancellationToken,
    ) -> Result<HostedResponse, TransportError> {
        self.started.fetch_add(1, Ordering::SeqCst);
        if let Some(barrier) = &self.barrier {
            barrier.wait();
        }
        let start = Instant::now();
        while start.elapsed() < self.max_wait {
            if cancel.is_cancelled() {
                self.saw_cancel.store(true, Ordering::SeqCst);
                return Err(TransportError::Cancelled);
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        Err(TransportError::DeadlineExceeded)
    }
}

#[test]
fn m8_operator_fanout_transports_satisfy_sync_bound() {
    fn assert_sync_transport<T: OperatorTransport + Sync>() {}
    assert_sync_transport::<OperatorClient>();
    assert_sync_transport::<TlsOperatorClient>();
}

#[test]
fn m8_operator_fanout_pre_dispatch_validation_rejects_without_spawning() {
    let calls = Arc::new(AtomicUsize::new(0));
    let challenge = sample_challenge();
    let scope = wire_scope();
    let deadline = Deadline::after(Duration::from_secs(1));
    let cancel = CancellationToken::new();

    // Empty slice
    let err = collect_operator_components(&[], scope.clone(), &challenge, deadline, &cancel)
        .expect_err("empty endpoints must fail");
    assert_eq!(err, OperatorExchangeError::Malformed("endpoints"));

    // Duplicate operator ID
    let t1 = CountingTransport {
        component: sample_component(operator_id(1)),
        calls: Arc::clone(&calls),
    };
    let dup = [
        OperatorEndpoint {
            transport: &t1,
            operator: operator_id(1),
            request_id: b"req-a".to_vec(),
        },
        OperatorEndpoint {
            transport: &t1,
            operator: operator_id(1),
            request_id: b"req-b".to_vec(),
        },
    ];
    let err = collect_operator_components(&dup, scope.clone(), &challenge, deadline, &cancel)
        .expect_err("duplicate operator must fail");
    assert_eq!(
        err,
        OperatorExchangeError::DuplicateOperator(operator_id(1))
    );

    // Above MAX_EXCHANGE_OPERATORS
    let too_many_transports: Vec<_> = (0..=MAX_EXCHANGE_OPERATORS)
        .map(|i| CountingTransport {
            component: sample_component(operator_id(u8::try_from(i).expect("u8"))),
            calls: Arc::clone(&calls),
        })
        .collect();
    let too_many_endpoints: Vec<_> = too_many_transports
        .iter()
        .enumerate()
        .map(|(i, transport)| OperatorEndpoint {
            transport,
            operator: operator_id(u8::try_from(i).expect("u8")),
            request_id: format!("req-{i}").into_bytes(),
        })
        .collect();
    let err = collect_operator_components(
        &too_many_endpoints,
        scope.clone(),
        &challenge,
        deadline,
        &cancel,
    )
    .expect_err("too many endpoints must fail");
    assert_eq!(err, OperatorExchangeError::Malformed("endpoints"));

    // Malformed challenge (missing trailing newline)
    let mut bad_challenge = challenge.clone();
    bad_challenge.note_text = b"no-newline".to_vec();
    let single = [OperatorEndpoint {
        transport: &t1,
        operator: operator_id(1),
        request_id: b"req-1".to_vec(),
    }];
    let err =
        collect_operator_components(&single, scope.clone(), &bad_challenge, deadline, &cancel)
            .expect_err("malformed challenge must fail");
    assert_eq!(err, OperatorExchangeError::Malformed("noteText"));

    // Pre-cancelled caller token
    let cancelled = CancellationToken::new();
    cancelled.cancel();
    let err = collect_operator_components(&single, scope, &challenge, deadline, &cancelled)
        .expect_err("pre-cancelled token must fail");
    assert_eq!(
        err,
        OperatorExchangeError::Transport(TransportError::Cancelled)
    );

    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "pre-dispatch validation must reject before invoking any transport"
    );
}

#[test]
fn m8_operator_fanout_runs_in_parallel_and_sorts_by_operator_id() {
    let in_flight = Arc::new(AtomicUsize::new(0));
    let peak_in_flight = Arc::new(AtomicUsize::new(0));
    // Deliberately reverse operator order and vary delays so completion order is scrambled.
    let delays_ms = [120u64, 80, 110, 90, 100, 85];
    let ids: Vec<[u8; 16]> = [6u8, 2, 5, 1, 4, 3].into_iter().map(operator_id).collect();
    let transports: Vec<_> = ids
        .iter()
        .zip(delays_ms)
        .map(|(&op, delay_ms)| DelayedTransport {
            component: sample_component(op),
            delay: Duration::from_millis(delay_ms),
            in_flight: Arc::clone(&in_flight),
            peak_in_flight: Arc::clone(&peak_in_flight),
        })
        .collect();
    let endpoints: Vec<_> = transports
        .iter()
        .zip(&ids)
        .map(|(transport, &operator)| OperatorEndpoint {
            transport,
            operator,
            request_id: format!("req-{}", operator[0]).into_bytes(),
        })
        .collect();

    let start = Instant::now();
    let collected = collect_operator_components(
        &endpoints,
        wire_scope(),
        &sample_challenge(),
        Deadline::after(Duration::from_secs(5)),
        &CancellationToken::new(),
    )
    .expect("parallel collection must succeed");
    let elapsed = start.elapsed();

    let sequential_sum = Duration::from_millis(delays_ms.iter().sum());
    assert!(
        elapsed < sequential_sum / 2,
        "expected parallel wall-clock speedup: elapsed={elapsed:?}, sequential_sum={sequential_sum:?}"
    );
    assert!(
        peak_in_flight.load(Ordering::SeqCst) > 1,
        "expected concurrent execution across multiple worker threads"
    );
    let returned_ids: Vec<[u8; 16]> = collected.iter().map(|c| c.operator).collect();
    assert_eq!(
        returned_ids,
        (1u8..=6).map(operator_id).collect::<Vec<_>>(),
        "returned components must be sorted in ascending operator ID order"
    );
}

#[test]
fn m8_operator_fanout_caps_worker_concurrency_for_large_batches() {
    let in_flight = Arc::new(AtomicUsize::new(0));
    let peak_in_flight = Arc::new(AtomicUsize::new(0));
    let count = 24usize;
    let transports: Vec<_> = (0..count)
        .map(|i| {
            let op = operator_id(u8::try_from(count - i).expect("u8"));
            DelayedTransport {
                component: sample_component(op),
                delay: Duration::from_millis(25),
                in_flight: Arc::clone(&in_flight),
                peak_in_flight: Arc::clone(&peak_in_flight),
            }
        })
        .collect();
    let endpoints: Vec<_> = transports
        .iter()
        .enumerate()
        .map(|(i, transport)| OperatorEndpoint {
            transport,
            operator: transport.component.operator,
            request_id: format!("batch-{i}").into_bytes(),
        })
        .collect();

    let collected = collect_operator_components(
        &endpoints,
        wire_scope(),
        &sample_challenge(),
        Deadline::after(Duration::from_secs(5)),
        &CancellationToken::new(),
    )
    .expect("24-operator batch must succeed");

    let peak = peak_in_flight.load(Ordering::SeqCst);
    assert!(
        (2..=16).contains(&peak),
        "expected bounded concurrency in 2..=16, observed peak={peak}"
    );
    assert_eq!(collected.len(), count);
    let expected_ids: Vec<[u8; 16]> = (1u8..=u8::try_from(count).expect("u8"))
        .map(operator_id)
        .collect();
    let actual_ids: Vec<[u8; 16]> = collected.iter().map(|c| c.operator).collect();
    assert_eq!(actual_ids, expected_ids);
}

#[test]
fn m8_operator_fanout_fails_fast_cancels_siblings_and_preserves_caller_token() {
    let started = Arc::new(AtomicUsize::new(0));
    let saw_cancel = Arc::new(AtomicBool::new(false));
    let caller_cancel = CancellationToken::new();

    let failing = FailingTransport {
        delay: Duration::from_millis(20),
        error: TransportError::Rejected("operator-down".into()),
    };
    let slow_workers: Vec<_> = (0..24)
        .map(|_| CancelAwareSlowTransport {
            started: Arc::clone(&started),
            saw_cancel: Arc::clone(&saw_cancel),
            max_wait: Duration::from_secs(5),
            barrier: None,
        })
        .collect();

    let mut endpoints = Vec::with_capacity(25);
    endpoints.push(OperatorEndpoint {
        transport: &failing,
        operator: operator_id(1),
        request_id: b"fail-1".to_vec(),
    });
    for (i, transport) in slow_workers.iter().enumerate() {
        endpoints.push(OperatorEndpoint {
            transport,
            operator: operator_id(u8::try_from(i + 2).expect("u8")),
            request_id: format!("slow-{i}").into_bytes(),
        });
    }

    let start = Instant::now();
    let err = collect_operator_components(
        &endpoints,
        wire_scope(),
        &sample_challenge(),
        Deadline::after(Duration::from_secs(5)),
        &caller_cancel,
    )
    .expect_err("failing endpoint must abort collection");
    let elapsed = start.elapsed();

    assert_eq!(
        err,
        OperatorExchangeError::Transport(TransportError::Rejected("operator-down".into()))
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "fail-fast cancellation should return promptly without waiting for 5s slow workers (elapsed={elapsed:?})"
    );
    assert!(
        saw_cancel.load(Ordering::SeqCst),
        "in-flight sibling workers must observe cooperative cancellation"
    );
    assert!(
        started.load(Ordering::SeqCst) < slow_workers.len(),
        "queued endpoints beyond worker concurrency must be skipped after failure (started={})",
        started.load(Ordering::SeqCst)
    );
    assert!(
        !caller_cancel.is_cancelled(),
        "internal worker abort must not mutate the caller-supplied CancellationToken"
    );
}

#[test]
fn m8_operator_fanout_propagates_external_caller_cancellation() {
    let started = Arc::new(AtomicUsize::new(0));
    let saw_cancel = Arc::new(AtomicBool::new(false));
    let barrier = Arc::new(Barrier::new(3)); // 2 workers + canceller thread
    let caller_cancel = CancellationToken::new();

    let t1 = CancelAwareSlowTransport {
        started: Arc::clone(&started),
        saw_cancel: Arc::clone(&saw_cancel),
        max_wait: Duration::from_secs(5),
        barrier: Some(Arc::clone(&barrier)),
    };
    let t2 = CancelAwareSlowTransport {
        started: Arc::clone(&started),
        saw_cancel: Arc::clone(&saw_cancel),
        max_wait: Duration::from_secs(5),
        barrier: Some(Arc::clone(&barrier)),
    };
    let endpoints = [
        OperatorEndpoint {
            transport: &t1,
            operator: operator_id(1),
            request_id: b"ext-1".to_vec(),
        },
        OperatorEndpoint {
            transport: &t2,
            operator: operator_id(2),
            request_id: b"ext-2".to_vec(),
        },
    ];

    let cancel_trigger = caller_cancel.clone();
    let trigger_handle = std::thread::spawn(move || {
        barrier.wait();
        cancel_trigger.cancel();
    });

    let start = Instant::now();
    let err = collect_operator_components(
        &endpoints,
        wire_scope(),
        &sample_challenge(),
        Deadline::after(Duration::from_secs(5)),
        &caller_cancel,
    )
    .expect_err("external cancellation must abort collection");
    let elapsed = start.elapsed();
    trigger_handle.join().expect("trigger join");

    assert_eq!(
        err,
        OperatorExchangeError::Transport(TransportError::Cancelled)
    );
    assert!(elapsed < Duration::from_secs(2));
    assert!(saw_cancel.load(Ordering::SeqCst));
    assert!(caller_cancel.is_cancelled());
}

#[test]
fn m8_operator_fanout_preserves_identity_and_epoch_validation() {
    let calls = Arc::new(AtomicUsize::new(0));
    let good = CountingTransport {
        component: sample_component(operator_id(1)),
        calls: Arc::clone(&calls),
    };
    // Returns operator 99 when expected operator is 2
    let wrong_id = CountingTransport {
        component: sample_component(operator_id(99)),
        calls: Arc::clone(&calls),
    };
    let endpoints = [
        OperatorEndpoint {
            transport: &good,
            operator: operator_id(1),
            request_id: b"id-1".to_vec(),
        },
        OperatorEndpoint {
            transport: &wrong_id,
            operator: operator_id(2),
            request_id: b"id-2".to_vec(),
        },
    ];
    let err = collect_operator_components(
        &endpoints,
        wire_scope(),
        &sample_challenge(),
        Deadline::after(Duration::from_secs(1)),
        &CancellationToken::new(),
    )
    .expect_err("mismatched operator identity must fail");
    assert_eq!(
        err,
        OperatorExchangeError::ComponentConflict("operatorIdentity")
    );

    // Returns mismatched roster epoch
    let mut wrong_epoch_component = sample_component(operator_id(2));
    wrong_epoch_component.roster_epoch = 7;
    let wrong_epoch = CountingTransport {
        component: wrong_epoch_component,
        calls: Arc::clone(&calls),
    };
    let endpoints = [
        OperatorEndpoint {
            transport: &good,
            operator: operator_id(1),
            request_id: b"ep-1".to_vec(),
        },
        OperatorEndpoint {
            transport: &wrong_epoch,
            operator: operator_id(2),
            request_id: b"ep-2".to_vec(),
        },
    ];
    let err = collect_operator_components(
        &endpoints,
        wire_scope(),
        &sample_challenge(),
        Deadline::after(Duration::from_secs(1)),
        &CancellationToken::new(),
    )
    .expect_err("mismatched roster epoch must fail");
    assert_eq!(err, OperatorExchangeError::MixedEpoch);
}
