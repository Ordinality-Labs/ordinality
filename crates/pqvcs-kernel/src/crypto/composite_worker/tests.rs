use std::sync::Arc;

use aws_lc_rs::signature::{ParsedPublicKey, ECDSA_P384_SHA384_ASN1};

use super::{
    thread, AtomicUsize, EcdsaDerSig, Ordering, WorkerJob, WorkerOutput, WorkerPool,
    ECDSA_P384_PUBLIC_KEY_LEN,
};
use crate::crypto::backend::{default_backend, MLDSA87_SIGNATURE_LEN};
use crate::crypto::keys::{KeyPair, Profile};
use crate::crypto::sign::{
    composite_message_array, verify_with_bytes, ParsedVerifyKey, VerifyScratch,
    MAX_ECDSA_P384_DER_LEN,
};
use crate::error::SigError;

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

    // 1st call warms up inline.
    let (out1, caller1) = pool.dispatch_or_inline_with_cpus(
        WorkerJob::SignEcdsa {
            key: ecdsa_sk.key_arc(),
            msg,
        },
        || 10usize,
        || 2,
    );
    assert_eq!(caller1, 10);
    assert!(pool.worker.get().is_none());
    let sig1 = match out1 {
        WorkerOutput::EcdsaSign(Ok(sig)) => sig,
        _ => panic!("expected EcdsaSign(Ok(_)) on warm-up call"),
    };

    // 2nd call spawns the persistent worker and signs on it.
    let (out2, caller2) = pool.dispatch_or_inline_with_cpus(
        WorkerJob::SignEcdsa {
            key: ecdsa_sk.key_arc(),
            msg,
        },
        || 20usize,
        || 2,
    );
    assert_eq!(caller2, 20);
    assert!(pool.worker.get().and_then(Option::as_ref).is_some());
    let sig2 = match out2 {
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
    assert!(matches!(single_core.worker.get(), Some(None)));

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

    // Contended multi-core pool: hold `worker.dispatch` and ensure try_lock falls back inline
    // without blocking or deadlocking.
    let contended = WorkerPool::new();
    let _ = contended.dispatch_or_inline_with_cpus(WorkerJob::GenerateEcdsa, || (), || 2);
    let _ = contended.dispatch_or_inline_with_cpus(WorkerJob::GenerateEcdsa, || (), || 2);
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
    // Sign twice so global composite_worker is warmed up and exercised.
    let _ = kp.sign(payload).unwrap();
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
