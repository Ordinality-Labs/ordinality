//! Regression test ensuring `VerifyWorkerPool::global()` is not initialized
//! until a multi-item verification batch actually dispatches two or more
//! prepared tasks in parallel.
//!
//! Kept in a dedicated integration test binary so the process starts with an
//! uninitialized `VerifyWorkerPool` global `OnceLock`.

use pqvcs_kernel::crypto::{
    verify_batch, KeyPair, ParsedVerifyKey, Profile, VerifyTask, VerifyWorkerPool,
};
use pqvcs_proof_verifier::shared_kernel_proof_verifier;
use pqvcs_wire_proofs::change_proof::{SignatureVerificationRefusal, SignatureVerificationRequest};

#[test]
fn worker_pool_initializes_lazily_on_multi_item_dispatch() {
    assert!(
        !VerifyWorkerPool::is_global_initialized(),
        "global worker pool must start uninitialized"
    );

    let verifier = shared_kernel_proof_verifier();
    assert!(
        !VerifyWorkerPool::is_global_initialized(),
        "shared_kernel_proof_verifier() must not eagerly initialize the worker pool"
    );

    let debug_repr = format!("{verifier:?}");
    assert!(debug_repr.contains("KernelProofSignatureVerifier"));
    assert!(debug_repr.contains("cache_len"));
    assert!(
        !VerifyWorkerPool::is_global_initialized(),
        "Debug formatting must not initialize the worker pool"
    );

    let kp1 = KeyPair::generate(Profile::Default).expect("generate first keypair");
    let pk1_bytes = kp1.public().encode();
    let alg1_id = kp1.alg().id();
    let parsed_pk1 = ParsedVerifyKey::from_public_key(kp1.public());

    let kp2 = KeyPair::generate(Profile::Default).expect("generate second keypair");
    let pk2_bytes = kp2.public().encode();
    let alg2_id = kp2.alg().id();

    let payload1 = b"lazy-pool-payload-1";
    let payload2 = b"lazy-pool-payload-2";
    let sig1 = kp1.sign(payload1).expect("sign payload1");
    let sig2 = kp2.sign(payload2).expect("sign payload2");
    let mut bad_sig1 = sig1.bytes().to_vec();
    bad_sig1[0] ^= 0xff;

    // 0-item batch via verifier.
    assert!(verifier.verify_signatures_batch(&[]).is_empty());
    assert!(
        !VerifyWorkerPool::is_global_initialized(),
        "empty verifier batch must not initialize the worker pool"
    );

    // 1-item direct verify_signature (valid, invalid, unsupported alg, malformed key).
    assert_eq!(
        verifier.verify_signature(alg1_id, &pk1_bytes, payload1, sig1.bytes()),
        Ok(())
    );
    assert_eq!(
        verifier.verify_signature(alg1_id, &pk1_bytes, payload1, &bad_sig1),
        Err(SignatureVerificationRefusal::Invalid)
    );
    assert_eq!(
        verifier.verify_signature(b"unknown-alg", &pk1_bytes, payload1, sig1.bytes()),
        Err(SignatureVerificationRefusal::UnsupportedAlgorithm)
    );
    assert_eq!(
        verifier.verify_signature(alg1_id, b"short-key", payload1, sig1.bytes()),
        Err(SignatureVerificationRefusal::Malformed)
    );
    assert!(
        !VerifyWorkerPool::is_global_initialized(),
        "single-signature verification must not initialize the worker pool"
    );

    // 1-item batch via verifier.
    let single_batch = [SignatureVerificationRequest {
        algorithm: alg1_id,
        public_key: &pk1_bytes,
        payload: payload1,
        signature: sig1.bytes(),
    }];
    assert_eq!(
        verifier.verify_signatures_batch(&single_batch),
        vec![Ok(())]
    );
    assert!(
        !VerifyWorkerPool::is_global_initialized(),
        "1-item verifier batch must not initialize the worker pool"
    );

    // Multi-item batch with zero valid keys (all refused before verification).
    let all_refused_batch = [
        SignatureVerificationRequest {
            algorithm: b"unknown-alg",
            public_key: &pk1_bytes,
            payload: payload1,
            signature: sig1.bytes(),
        },
        SignatureVerificationRequest {
            algorithm: alg1_id,
            public_key: b"malformed-pk",
            payload: payload1,
            signature: sig1.bytes(),
        },
    ];
    assert_eq!(
        verifier.verify_signatures_batch(&all_refused_batch),
        vec![
            Err(SignatureVerificationRefusal::UnsupportedAlgorithm),
            Err(SignatureVerificationRefusal::Malformed),
        ]
    );
    assert!(
        !VerifyWorkerPool::is_global_initialized(),
        "all-refused batch must not initialize the worker pool"
    );

    // Mixed-refusal multi-item batch with at most one valid key (1 prepared item).
    let mixed_valid_single = [
        SignatureVerificationRequest {
            algorithm: b"unknown-alg",
            public_key: &pk1_bytes,
            payload: payload1,
            signature: sig1.bytes(),
        },
        SignatureVerificationRequest {
            algorithm: alg1_id,
            public_key: &pk1_bytes,
            payload: payload1,
            signature: sig1.bytes(),
        },
        SignatureVerificationRequest {
            algorithm: alg1_id,
            public_key: b"malformed-pk",
            payload: payload1,
            signature: sig1.bytes(),
        },
    ];
    assert_eq!(
        verifier.verify_signatures_batch(&mixed_valid_single),
        vec![
            Err(SignatureVerificationRefusal::UnsupportedAlgorithm),
            Ok(()),
            Err(SignatureVerificationRefusal::Malformed),
        ]
    );
    assert!(
        !VerifyWorkerPool::is_global_initialized(),
        "mixed-refusal batch with 1 prepared item must run inline without initializing the worker pool"
    );

    // Mixed-refusal multi-item batch with 1 valid key whose signature is invalid.
    let mixed_invalid_single = [
        SignatureVerificationRequest {
            algorithm: alg1_id,
            public_key: b"malformed-pk",
            payload: payload1,
            signature: sig1.bytes(),
        },
        SignatureVerificationRequest {
            algorithm: alg1_id,
            public_key: &pk1_bytes,
            payload: payload1,
            signature: &bad_sig1,
        },
    ];
    assert_eq!(
        verifier.verify_signatures_batch(&mixed_invalid_single),
        vec![
            Err(SignatureVerificationRefusal::Malformed),
            Err(SignatureVerificationRefusal::Invalid),
        ]
    );
    assert!(
        !VerifyWorkerPool::is_global_initialized(),
        "mixed-refusal batch with 1 invalid prepared item must not initialize the worker pool"
    );

    // Top-level pqvcs_kernel::crypto::verify_batch with 0 and 1 tasks.
    assert!(verify_batch(&[]).is_empty());
    let single_task = [VerifyTask::new(
        &parsed_pk1,
        payload1,
        kp1.alg(),
        sig1.bytes(),
    )];
    assert_eq!(verify_batch(&single_task), vec![Ok(())]);
    let single_bad_task = [VerifyTask::new(&parsed_pk1, payload1, kp1.alg(), &bad_sig1)];
    assert!(matches!(
        verify_batch(&single_bad_task).as_slice(),
        [Err(_)]
    ));
    assert!(
        !VerifyWorkerPool::is_global_initialized(),
        "top-level verify_batch with 0 or 1 tasks must not initialize the worker pool"
    );

    // 2-item valid batch MUST initialize the worker pool and return exact results.
    let two_item_batch = [
        SignatureVerificationRequest {
            algorithm: alg1_id,
            public_key: &pk1_bytes,
            payload: payload1,
            signature: sig1.bytes(),
        },
        SignatureVerificationRequest {
            algorithm: alg2_id,
            public_key: &pk2_bytes,
            payload: payload2,
            signature: sig2.bytes(),
        },
    ];
    assert_eq!(
        verifier.verify_signatures_batch(&two_item_batch),
        vec![Ok(()), Ok(())]
    );
    assert!(
        VerifyWorkerPool::is_global_initialized(),
        "2-item prepared batch must initialize the global worker pool"
    );

    // Subsequent mixed 2-item batch with one bad signature continues to return exact results.
    let two_item_mixed = [
        SignatureVerificationRequest {
            algorithm: alg1_id,
            public_key: &pk1_bytes,
            payload: payload1,
            signature: &bad_sig1,
        },
        SignatureVerificationRequest {
            algorithm: alg2_id,
            public_key: &pk2_bytes,
            payload: payload2,
            signature: sig2.bytes(),
        },
    ];
    assert_eq!(
        verifier.verify_signatures_batch(&two_item_mixed),
        vec![Err(SignatureVerificationRefusal::Invalid), Ok(())]
    );
}
