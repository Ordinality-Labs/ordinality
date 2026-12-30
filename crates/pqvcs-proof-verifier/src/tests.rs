use super::{
    Arc, KernelProofSignatureVerifier, ProofSignatureVerifier, SignatureVerificationRefusal,
    SignatureVerificationRequest,
};
use std::thread;

use pqvcs_kernel::crypto::{KeyPair, Profile};

#[test]
fn verifies_single_and_batch_and_maps_refusals() {
    let kp = KeyPair::generate(Profile::Default).unwrap();
    let pk_bytes = kp.public().encode();
    let alg_id = kp.alg().id();

    let m1 = b"payload-one";
    let m2 = b"payload-two";
    let s1 = kp.sign(m1).unwrap();
    let mut bad_s2 = kp.sign(m2).unwrap().bytes().to_vec();
    bad_s2[5] ^= 0xaa;

    let verifier = KernelProofSignatureVerifier::with_cache_capacity(8);

    assert_eq!(
        verifier.verify_signature(alg_id, &pk_bytes, m1, s1.bytes()),
        Ok(())
    );
    assert_eq!(verifier.cache_len(), 1);
    assert_eq!(
        verifier.verify_signature(b"unknown-alg", &pk_bytes, m1, s1.bytes()),
        Err(SignatureVerificationRefusal::UnsupportedAlgorithm)
    );
    assert_eq!(
        verifier.verify_signature(alg_id, b"short-pk", m1, s1.bytes()),
        Err(SignatureVerificationRefusal::Malformed)
    );
    assert_eq!(
        verifier.verify_signature(alg_id, &pk_bytes, m2, &bad_s2),
        Err(SignatureVerificationRefusal::Invalid)
    );

    let batch = [
        SignatureVerificationRequest {
            algorithm: alg_id,
            public_key: &pk_bytes,
            payload: m1,
            signature: s1.bytes(),
        },
        SignatureVerificationRequest {
            algorithm: b"unknown-alg",
            public_key: &pk_bytes,
            payload: m1,
            signature: s1.bytes(),
        },
        SignatureVerificationRequest {
            algorithm: alg_id,
            public_key: b"bad-pk",
            payload: m1,
            signature: s1.bytes(),
        },
        SignatureVerificationRequest {
            algorithm: alg_id,
            public_key: &pk_bytes,
            payload: m2,
            signature: &bad_s2,
        },
    ];
    let outcomes = verifier.verify_signatures_batch(&batch);
    assert_eq!(
        outcomes,
        vec![
            Ok(()),
            Err(SignatureVerificationRefusal::UnsupportedAlgorithm),
            Err(SignatureVerificationRefusal::Malformed),
            Err(SignatureVerificationRefusal::Invalid),
        ]
    );
}

#[test]
fn bounded_cache_evicts_and_survives_concurrent_stress() {
    struct Sample {
        alg: Vec<u8>,
        pk: Vec<u8>,
        payload: Vec<u8>,
        sig: Vec<u8>,
    }
    let cap = 4;
    let verifier = Arc::new(KernelProofSignatureVerifier::with_cache_capacity(cap));
    let keys: Vec<Sample> = (0..10)
        .map(|i| {
            let kp = KeyPair::generate(Profile::Default).unwrap();
            let payload = format!("stress-msg-{i}").into_bytes();
            let sig = kp.sign(&payload).unwrap().bytes().to_vec();
            Sample {
                alg: kp.alg().id().to_vec(),
                pk: kp.public().encode(),
                payload,
                sig,
            }
        })
        .collect();
    let keys = Arc::new(keys);

    let mut threads = Vec::new();
    for tid in 0..8 {
        let verifier = Arc::clone(&verifier);
        let keys = Arc::clone(&keys);
        threads.push(thread::spawn(move || {
            for iter in 0..12 {
                let i0 = (tid + iter) % keys.len();
                let i1 = (tid + iter + 1) % keys.len();
                let i2 = (tid + iter + 2) % keys.len();
                let batch = [
                    SignatureVerificationRequest {
                        algorithm: &keys[i0].alg,
                        public_key: &keys[i0].pk,
                        payload: &keys[i0].payload,
                        signature: &keys[i0].sig,
                    },
                    SignatureVerificationRequest {
                        algorithm: &keys[i1].alg,
                        public_key: &keys[i1].pk,
                        payload: &keys[i1].payload,
                        signature: &keys[i1].sig,
                    },
                    SignatureVerificationRequest {
                        algorithm: &keys[i2].alg,
                        public_key: &keys[i2].pk,
                        payload: &keys[i2].payload,
                        signature: &keys[i2].sig,
                    },
                ];
                let res = verifier.verify_signatures_batch(&batch);
                assert_eq!(res, vec![Ok(()), Ok(()), Ok(())]);
                assert!(verifier.cache_len() <= cap);
            }
        }));
    }
    for handle in threads {
        handle.join().unwrap();
    }
    assert!(verifier.cache_len() <= cap);
}
