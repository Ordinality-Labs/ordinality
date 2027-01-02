use std::sync::Arc;

use aws_lc_rs::signature::{ParsedPublicKey, ECDSA_P384_SHA384_ASN1};

use super::{
    thread, AtomicUsize, EcdsaDerSig, Ordering, TestPoolHook, WorkerJob, WorkerOutput, WorkerPool,
    ECDSA_P384_PUBLIC_KEY_LEN, TEST_POOL_OVERRIDE, WORKER_WARMUP_INLINE_CALLS,
};
use crate::crypto::backend::{default_backend, MLDSA87_SIGNATURE_LEN};
use crate::crypto::keys::{KeyPair, Profile};
use crate::crypto::sign::{
    composite_message_array, verify_with_bytes, ParsedVerifyKey, VerifyScratch,
    MAX_ECDSA_P384_DER_LEN,
};
use crate::error::SigError;

#[test]
fn first_three_calls_run_inline_without_spawning_worker_and_subsequent_calls_reuse_worker() {
    assert_eq!(WORKER_WARMUP_INLINE_CALLS, 3);
    let pool = WorkerPool::new();
    let probes = AtomicUsize::new(0);
    let probe_multi_core = || {
        probes.fetch_add(1, Ordering::Relaxed);
        2
    };

    // Calls 1..=3: run inline on calling thread, never probing CPUs or spawning worker.
    for call_num in 1..=WORKER_WARMUP_INLINE_CALLS {
        let (out, caller) = pool.dispatch_or_inline_with_cpus(
            WorkerJob::GenerateEcdsa,
            || call_num,
            probe_multi_core,
        );
        assert!(matches!(out, WorkerOutput::Ecdsa(Ok(_))));
        assert_eq!(caller, call_num);
        assert_eq!(
            probes.load(Ordering::Relaxed),
            0,
            "warm-up call {call_num} must not probe available_parallelism()"
        );
        assert!(
            pool.worker.get().is_none(),
            "warm-up call {call_num} must not initialize pqvcs-composite-key worker"
        );
    }

    // 4th call: probes CPUs once and initializes the persistent worker.
    let (out4, caller4) =
        pool.dispatch_or_inline_with_cpus(WorkerJob::GenerateEcdsa, || 4usize, probe_multi_core);
    assert!(matches!(out4, WorkerOutput::Ecdsa(Ok(_))));
    assert_eq!(caller4, 4);
    assert_eq!(probes.load(Ordering::Relaxed), 1);
    let worker4 = pool
        .worker
        .get()
        .and_then(Option::as_ref)
        .expect("fourth composite call must spawn worker on multi-core host");
    let worker4_ptr = std::ptr::from_ref(worker4);

    // 5th call: reuses the exact same worker without re-probing.
    let (out5, caller5) =
        pool.dispatch_or_inline_with_cpus(WorkerJob::GenerateEcdsa, || 5usize, probe_multi_core);
    assert!(matches!(out5, WorkerOutput::Ecdsa(Ok(_))));
    assert_eq!(caller5, 5);
    assert_eq!(probes.load(Ordering::Relaxed), 1);
    let worker5 = pool
        .worker
        .get()
        .and_then(Option::as_ref)
        .expect("fifth composite call must reuse worker");
    assert!(std::ptr::eq(worker4_ptr, std::ptr::from_ref(worker5)));
}

#[test]
fn single_core_host_falls_back_inline_without_spawning_worker() {
    let pool = WorkerPool::new();
    for call_num in 1..=WORKER_WARMUP_INLINE_CALLS {
        let (out, _) = pool.dispatch_or_inline_with_cpus(WorkerJob::GenerateEcdsa, || (), || 1);
        assert!(matches!(out, WorkerOutput::Ecdsa(Ok(_))));
        assert!(
            pool.worker.get().is_none(),
            "warm-up call {call_num} must not probe CPUs"
        );
    }

    let (out4, _) = pool.dispatch_or_inline_with_cpus(WorkerJob::GenerateEcdsa, || (), || 1);
    assert!(matches!(out4, WorkerOutput::Ecdsa(Ok(_))));
    assert!(
        matches!(pool.worker.get(), Some(None)),
        "single-core host must record None on fourth call and stay inline"
    );
}

#[test]
fn host_dispatch_gates_first_three_calls_and_initializes_on_fourth_call() {
    let pool = WorkerPool::new();
    for call_num in 1..=WORKER_WARMUP_INLINE_CALLS {
        let (out, _) = pool.dispatch_or_inline(WorkerJob::GenerateEcdsa, || ());
        assert!(matches!(out, WorkerOutput::Ecdsa(Ok(_))));
        assert!(
            pool.worker.get().is_none(),
            "warm-up call {call_num} must stay inline"
        );
    }

    let (out4, _) = pool.dispatch_or_inline(WorkerJob::GenerateEcdsa, || ());
    assert!(matches!(out4, WorkerOutput::Ecdsa(Ok(_))));
    let cpus = thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1);
    if cpus > 1 {
        assert!(pool.worker.get().and_then(Option::as_ref).is_some());
    } else {
        assert!(matches!(pool.worker.get(), Some(None)));
    }
}

#[test]
fn overlapped_sign_and_verify_dispatch_on_multi_core_pool() {
    let pool = WorkerPool::new();
    let kp = KeyPair::generate(Profile::Default).unwrap();
    let ecdsa_sk = kp.ecdsa_private().unwrap();
    let ecdsa_pk_bytes: [u8; ECDSA_P384_PUBLIC_KEY_LEN] =
        kp.public().ecdsa().unwrap().try_into().unwrap();
    let parsed_ecdsa = Arc::new(
        ParsedPublicKey::new(&ECDSA_P384_SHA384_ASN1, kp.public().ecdsa().unwrap()).unwrap(),
    );
    let msg = composite_message_array(b"composite-worker-overlap-test");

    // Calls 1..=3 warm up inline without initializing the worker.
    let mut sig1 = None;
    for call_num in 1..=WORKER_WARMUP_INLINE_CALLS {
        let (out, caller) = pool.dispatch_or_inline_with_cpus(
            WorkerJob::SignEcdsa {
                key: ecdsa_sk.key_arc(),
                msg,
            },
            || call_num,
            || 2,
        );
        assert_eq!(caller, call_num);
        assert!(
            pool.worker.get().is_none(),
            "warm-up sign call {call_num} must stay inline"
        );
        let sig = match out {
            WorkerOutput::EcdsaSign(Ok(sig)) => sig,
            _ => panic!("expected EcdsaSign(Ok(_)) on warm-up call {call_num}"),
        };
        sig1 = Some(sig);
    }
    let sig1 = sig1.expect("warm-up calls must produce a signature");

    // 4th call spawns the persistent worker and signs on it.
    let (out4, caller4) = pool.dispatch_or_inline_with_cpus(
        WorkerJob::SignEcdsa {
            key: ecdsa_sk.key_arc(),
            msg,
        },
        || 20usize,
        || 2,
    );
    assert_eq!(caller4, 20);
    assert!(pool.worker.get().and_then(Option::as_ref).is_some());
    let sig2 = match out4 {
        WorkerOutput::EcdsaSign(Ok(sig)) => sig,
        _ => panic!("expected EcdsaSign(Ok(_)) on worker"),
    };

    // Verify both signatures via VerifyUnparsedEcdsa and VerifyParsedEcdsa on the worker.
    for sig in [sig1, sig2] {
        let (unparsed_out, c) = pool.dispatch_or_inline_with_cpus(
            WorkerJob::VerifyUnparsedEcdsa {
                pk: ecdsa_pk_bytes,
                msg,
                sig,
            },
            || 30usize,
            || 2,
        );
        assert_eq!(c, 30);
        assert!(matches!(unparsed_out, WorkerOutput::EcdsaVerify(Ok(()))));

        let (parsed_out, c) = pool.dispatch_or_inline_with_cpus(
            WorkerJob::VerifyParsedEcdsa {
                pk: Arc::clone(&parsed_ecdsa),
                msg,
                sig,
            },
            || 40usize,
            || 2,
        );
        assert_eq!(c, 40);
        assert!(matches!(parsed_out, WorkerOutput::EcdsaVerify(Ok(()))));
    }

    // Tampered message must fail with SigError::EcdsaFailed on both verify paths.
    let mut bad_msg = msg;
    bad_msg[0] ^= 0xFF;
    let (bad_unparsed, _) = pool.dispatch_or_inline_with_cpus(
        WorkerJob::VerifyUnparsedEcdsa {
            pk: ecdsa_pk_bytes,
            msg: bad_msg,
            sig: sig2,
        },
        || (),
        || 2,
    );
    assert!(matches!(
        bad_unparsed,
        WorkerOutput::EcdsaVerify(Err(SigError::EcdsaFailed))
    ));

    let (bad_parsed, _) = pool.dispatch_or_inline_with_cpus(
        WorkerJob::VerifyParsedEcdsa {
            pk: Arc::clone(&parsed_ecdsa),
            msg: bad_msg,
            sig: sig2,
        },
        || (),
        || 2,
    );
    assert!(matches!(
        bad_parsed,
        WorkerOutput::EcdsaVerify(Err(SigError::EcdsaFailed))
    ));
}

#[test]
fn single_core_and_contended_sign_verify_fall_back_inline() {
    let kp = KeyPair::generate(Profile::Default).unwrap();
    let ecdsa_sk = kp.ecdsa_private().unwrap();
    let ecdsa_pk_bytes: [u8; ECDSA_P384_PUBLIC_KEY_LEN] =
        kp.public().ecdsa().unwrap().try_into().unwrap();
    let parsed_ecdsa = Arc::new(
        ParsedPublicKey::new(&ECDSA_P384_SHA384_ASN1, kp.public().ecdsa().unwrap()).unwrap(),
    );
    let msg = composite_message_array(b"composite-worker-fallback-test");

    // Single-core pool never spawns a worker and runs sign/verify inline.
    let single_core = WorkerPool::new();
    let (out1, _) = single_core.dispatch_or_inline_with_cpus(
        WorkerJob::SignEcdsa {
            key: ecdsa_sk.key_arc(),
            msg,
        },
        || (),
        || 1,
    );
    let sig = match out1 {
        WorkerOutput::EcdsaSign(Ok(sig)) => sig,
        _ => panic!("expected inline SignEcdsa(Ok(_)) on single-core warm-up"),
    };
    assert!(single_core.worker.get().is_none());

    let (out2, _) = single_core.dispatch_or_inline_with_cpus(
        WorkerJob::VerifyUnparsedEcdsa {
            pk: ecdsa_pk_bytes,
            msg,
            sig,
        },
        || (),
        || 1,
    );
    assert!(matches!(out2, WorkerOutput::EcdsaVerify(Ok(()))));
    assert!(single_core.worker.get().is_none());

    let (out3, _) = single_core.dispatch_or_inline_with_cpus(
        WorkerJob::VerifyParsedEcdsa {
            pk: Arc::clone(&parsed_ecdsa),
            msg,
            sig,
        },
        || (),
        || 1,
    );
    assert!(matches!(out3, WorkerOutput::EcdsaVerify(Ok(()))));
    assert!(single_core.worker.get().is_none());

    // 4th call passes warm-up gate, probes single-core, records None, and stays inline.
    let (out4, _) = single_core.dispatch_or_inline_with_cpus(
        WorkerJob::VerifyParsedEcdsa {
            pk: Arc::clone(&parsed_ecdsa),
            msg,
            sig,
        },
        || (),
        || 1,
    );
    assert!(matches!(out4, WorkerOutput::EcdsaVerify(Ok(()))));
    assert!(matches!(single_core.worker.get(), Some(None)));

    // Contended multi-core pool: hold `worker.dispatch` and ensure try_lock falls back inline
    // without blocking or deadlocking.
    let contended = WorkerPool::new();
    for _ in 0..=WORKER_WARMUP_INLINE_CALLS {
        let _ = contended.dispatch_or_inline_with_cpus(WorkerJob::GenerateEcdsa, || (), || 2);
    }
    let worker = contended
        .worker
        .get()
        .and_then(Option::as_ref)
        .expect("worker must be initialized on multi-core pool");
    let _held = worker.dispatch.lock().unwrap();

    let (sign_out, _) = contended.dispatch_or_inline_with_cpus(
        WorkerJob::SignEcdsa {
            key: ecdsa_sk.key_arc(),
            msg,
        },
        || (),
        || 2,
    );
    let contended_sig = match sign_out {
        WorkerOutput::EcdsaSign(Ok(s)) => s,
        _ => panic!("expected contended inline SignEcdsa(Ok(_))"),
    };

    let (unparsed_out, _) = contended.dispatch_or_inline_with_cpus(
        WorkerJob::VerifyUnparsedEcdsa {
            pk: ecdsa_pk_bytes,
            msg,
            sig: contended_sig,
        },
        || (),
        || 2,
    );
    assert!(matches!(unparsed_out, WorkerOutput::EcdsaVerify(Ok(()))));

    let (parsed_out, _) = contended.dispatch_or_inline_with_cpus(
        WorkerJob::VerifyParsedEcdsa {
            pk: Arc::clone(&parsed_ecdsa),
            msg,
            sig: contended_sig,
        },
        || (),
        || 2,
    );
    assert!(matches!(parsed_out, WorkerOutput::EcdsaVerify(Ok(()))));
}

#[test]
fn error_precedence_and_malformed_rejection_for_overlapped_verify() {
    let kp = KeyPair::generate(Profile::Default).unwrap();
    let payload = b"error-precedence-payload";
    // Sign enough times so global composite_worker is warmed up and exercised
    // even when this test runs in isolation.
    for _ in 0..WORKER_WARMUP_INLINE_CALLS {
        let _ = kp.sign(payload).unwrap();
    }
    let sig = kp.sign(payload).unwrap();
    let parsed = ParsedVerifyKey::from_public_key(kp.public());
    let mut scratch = VerifyScratch::new().unwrap();

    // Valid signature passes both paths.
    verify_with_bytes(
        default_backend(),
        kp.public(),
        payload,
        sig.alg(),
        sig.bytes(),
    )
    .unwrap();
    parsed
        .verify_signature_bytes(&mut scratch, payload, sig.alg(), sig.bytes())
        .unwrap();

    // When BOTH ML-DSA and ECDSA halves are corrupted, ML-DSA error takes precedence.
    let mut both_bad = sig.bytes().to_vec();
    both_bad[0] ^= 0xFF;
    let last_idx = both_bad.len() - 1;
    both_bad[last_idx] ^= 0xFF;
    assert_eq!(
        verify_with_bytes(
            default_backend(),
            kp.public(),
            payload,
            sig.alg(),
            &both_bad
        ),
        Err(SigError::MlDsaFailed)
    );
    assert_eq!(
        parsed.verify_signature_bytes(&mut scratch, payload, sig.alg(), &both_bad),
        Err(SigError::MlDsaFailed)
    );

    // When ONLY the ECDSA half is corrupted, EcdsaFailed is returned.
    let mut ecdsa_bad = sig.bytes().to_vec();
    ecdsa_bad[last_idx] ^= 0xFF;
    assert_eq!(
        verify_with_bytes(
            default_backend(),
            kp.public(),
            payload,
            sig.alg(),
            &ecdsa_bad
        ),
        Err(SigError::EcdsaFailed)
    );
    assert_eq!(
        parsed.verify_signature_bytes(&mut scratch, payload, sig.alg(), &ecdsa_bad),
        Err(SigError::EcdsaFailed)
    );

    // Malformed lengths are rejected before dispatching.
    let too_short = vec![0u8; MLDSA87_SIGNATURE_LEN - 1];
    let empty_ecdsa = vec![0u8; MLDSA87_SIGNATURE_LEN];
    let too_long = vec![0u8; MLDSA87_SIGNATURE_LEN + MAX_ECDSA_P384_DER_LEN + 1];
    for malformed in [&too_short, &empty_ecdsa, &too_long] {
        assert_eq!(
            verify_with_bytes(
                default_backend(),
                kp.public(),
                payload,
                sig.alg(),
                malformed
            ),
            Err(SigError::Malformed)
        );
        assert_eq!(
            parsed.verify_signature_bytes(&mut scratch, payload, sig.alg(), malformed),
            Err(SigError::Malformed)
        );
    }

    assert!(EcdsaDerSig::from_slice(&[0u8; MAX_ECDSA_P384_DER_LEN]).is_some());
    assert!(EcdsaDerSig::from_slice(&[0u8; MAX_ECDSA_P384_DER_LEN + 1]).is_none());
}

struct TestPoolOverrideGuard;

impl Drop for TestPoolOverrideGuard {
    fn drop(&mut self) {
        TEST_POOL_OVERRIDE.with(|slot| {
            *slot.borrow_mut() = None;
        });
    }
}

#[test]
fn single_shot_composite_sign_lifecycle_runs_inline_without_spawning_worker() {
    // Generate the exportable composite secret key before installing the
    // isolated pool hook, mirroring a single-shot CLI loading an existing key
    // from disk.
    let (_, secret) = KeyPair::generate_exportable(Profile::Default).unwrap();

    let pool = Arc::new(WorkerPool::new());
    let cpu_probes = Arc::new(AtomicUsize::new(0));
    TEST_POOL_OVERRIDE.with(|slot| {
        *slot.borrow_mut() = Some(TestPoolHook {
            pool: Arc::clone(&pool),
            cpu_probes: Arc::clone(&cpu_probes),
        });
    });
    let _guard = TestPoolOverrideGuard;

    let payload = b"single-shot-composite-signing-lifecycle";

    // Step 1: composite key expansion (SecretKey::key_pair) -> call 1 inline.
    let kp = secret.key_pair().unwrap();
    assert_eq!(pool.calls.load(Ordering::Relaxed), 1);
    assert_eq!(
        cpu_probes.load(Ordering::Relaxed),
        0,
        "key expansion must not probe available_parallelism()"
    );
    assert!(
        pool.worker.get().is_none(),
        "key expansion must not initialize pqvcs-composite-key worker"
    );

    // Step 2: composite signing (KeyPair::sign) -> call 2 inline.
    let sig = kp.sign(payload).unwrap();
    assert_eq!(pool.calls.load(Ordering::Relaxed), 2);
    assert_eq!(
        cpu_probes.load(Ordering::Relaxed),
        0,
        "single-shot signing must not probe available_parallelism()"
    );
    assert!(
        pool.worker.get().is_none(),
        "single-shot signing must not initialize pqvcs-composite-key worker"
    );

    // Step 3: Requirement 8.6 self-verification (ParsedVerifyKey::verify_signature_bytes) -> call 3 inline.
    let parsed = ParsedVerifyKey::from_public_key(kp.public());
    let mut scratch = VerifyScratch::new().unwrap();
    parsed
        .verify_signature_bytes(&mut scratch, payload, sig.alg(), sig.bytes())
        .unwrap();
    assert_eq!(pool.calls.load(Ordering::Relaxed), 3);
    assert_eq!(
        cpu_probes.load(Ordering::Relaxed),
        0,
        "Requirement 8.6 self-verification must not probe available_parallelism()"
    );
    assert!(
        pool.worker.get().is_none(),
        "Requirement 8.6 self-verification must not initialize pqvcs-composite-key worker"
    );

    // Step 4: a 4th composite operation initializes and uses the persistent worker.
    parsed
        .verify_signature_bytes(&mut scratch, payload, sig.alg(), sig.bytes())
        .unwrap();
    assert_eq!(
        cpu_probes.load(Ordering::Relaxed),
        1,
        "fourth composite operation must probe available_parallelism() once"
    );
    assert!(
        pool.worker.get().and_then(Option::as_ref).is_some(),
        "fourth composite operation must spawn pqvcs-composite-key worker on multi-core host"
    );
}
