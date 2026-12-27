use std::sync::Arc;
use std::thread;

use pqvcs_kernel::crypto::backend::MLDSA87_SIGNATURE_LEN;
use pqvcs_kernel::crypto::keys::{KeyPair, Profile, PublicKey, SigAlgorithm};
use pqvcs_kernel::crypto::sign::{
    verify_signature, ParsedVerifyKey, Signature, VerifyScratch, MAX_ECDSA_P384_DER_LEN,
};
use pqvcs_kernel::crypto::verify_pool::{VerifyTask, VerifyWorkerPool};
use pqvcs_kernel::error::SigError;

const RFC10073_COMPOSITE: &str =
    include_str!("../../vectors/rfc10073/id-mldsa87-ecdsa-p384-sha512.txt");

fn hex_field(text: &str, name: &str) -> Vec<u8> {
    let line = text
        .lines()
        .find(|l| l.split_once(" = ").map(|(k, _)| k) == Some(name))
        .unwrap();
    hex::decode(line.split_once(" = ").unwrap().1).unwrap()
}

#[test]
fn sig_error_precedence_when_both_halves_fail() {
    let kp = KeyPair::generate(Profile::Default).unwrap();
    let payload = b"both-halves-precedence-payload";
    let valid_sig = kp.sign(payload).unwrap();
    let alg = valid_sig.alg();
    let parsed = ParsedVerifyKey::from_public_key(kp.public());
    let mut scratch = VerifyScratch::new().unwrap();

    // Corrupt both ML-DSA-87 half and ECDSA P-384 half (valid length bounds).
    let mut both_bad = valid_sig.bytes().to_vec();
    both_bad[0] ^= 0x80;
    *both_bad.last_mut().unwrap() ^= 0x01;
    let both_bad_sig = Signature::new(alg, both_bad.clone());

    assert_eq!(
        verify_signature(kp.public(), payload, &both_bad_sig),
        Err(SigError::MlDsaFailed)
    );
    assert_eq!(
        parsed.verify_signature(&mut scratch, payload, &both_bad_sig),
        Err(SigError::MlDsaFailed)
    );
    assert_eq!(
        VerifyWorkerPool::verify_one(&parsed, payload, alg, &both_bad),
        Err(SigError::MlDsaFailed)
    );

    let single_pool = VerifyWorkerPool::new(1);
    let multi_pool = VerifyWorkerPool::new(4);
    let task = VerifyTask::new(&parsed, payload, alg, &both_bad);
    assert_eq!(
        single_pool.verify_batch(&[task]),
        vec![Err(SigError::MlDsaFailed)]
    );
    assert_eq!(
        multi_pool.verify_batch(&[task]),
        vec![Err(SigError::MlDsaFailed)]
    );
    assert_eq!(
        multi_pool.verify_batch(&[task, task]),
        vec![Err(SigError::MlDsaFailed), Err(SigError::MlDsaFailed)]
    );

    // Corrupt only ECDSA half -> must report EcdsaFailed across all paths.
    let mut ecdsa_only_bad = valid_sig.bytes().to_vec();
    *ecdsa_only_bad.last_mut().unwrap() ^= 0x01;
    let ecdsa_only_sig = Signature::new(alg, ecdsa_only_bad.clone());
    assert_eq!(
        verify_signature(kp.public(), payload, &ecdsa_only_sig),
        Err(SigError::EcdsaFailed)
    );
    assert_eq!(
        parsed.verify_signature(&mut scratch, payload, &ecdsa_only_sig),
        Err(SigError::EcdsaFailed)
    );
    assert_eq!(
        VerifyWorkerPool::verify_one(&parsed, payload, alg, &ecdsa_only_bad),
        Err(SigError::EcdsaFailed)
    );
}

#[test]
fn strict_der_malleability_rejected_across_all_verify_paths() {
    let kp = KeyPair::generate(Profile::Default).unwrap();
    let payload = b"strict-der-parallel-halves";
    // Pick a signature whose ECDSA DER half is < MAX_ECDSA_P384_DER_LEN so +1-byte
    // non-DER mutations stay within the length bound and reach AWS-LC's DER parser.
    let valid_sig = loop {
        let sig = kp.sign(payload).unwrap();
        if sig.bytes().len() - MLDSA87_SIGNATURE_LEN < MAX_ECDSA_P384_DER_LEN {
            break sig;
        }
    };
    let alg = valid_sig.alg();
    let (mldsa_half, ecdsa_half) = valid_sig.bytes().split_at(MLDSA87_SIGNATURE_LEN);
    assert_eq!(ecdsa_half[0], 0x30);

    // Non-DER variant 1: trailing zero byte after valid DER sequence.
    let mut trailing = Vec::with_capacity(valid_sig.bytes().len() + 1);
    trailing.extend_from_slice(mldsa_half);
    trailing.extend_from_slice(ecdsa_half);
    trailing.push(0x00);

    // Non-DER variant 2: long-form SEQUENCE length (0x30 0x81 <len> <body>).
    let mut long_form = Vec::with_capacity(valid_sig.bytes().len() + 1);
    long_form.extend_from_slice(mldsa_half);
    long_form.push(0x30);
    long_form.push(0x81);
    long_form.push(ecdsa_half[1]);
    long_form.extend_from_slice(&ecdsa_half[2..]);

    let parsed = ParsedVerifyKey::from_public_key(kp.public());
    let mut scratch = VerifyScratch::new().unwrap();
    let multi_pool = VerifyWorkerPool::new(4);

    for bad_bytes in [&trailing, &long_form] {
        let bad_sig = Signature::new(alg, bad_bytes.clone());
        assert_eq!(
            verify_signature(kp.public(), payload, &bad_sig),
            Err(SigError::EcdsaFailed)
        );
        assert_eq!(
            parsed.verify_signature(&mut scratch, payload, &bad_sig),
            Err(SigError::EcdsaFailed)
        );
        assert_eq!(
            VerifyWorkerPool::verify_one(&parsed, payload, alg, bad_bytes),
            Err(SigError::EcdsaFailed)
        );
        assert_eq!(
            multi_pool.verify_batch(&[VerifyTask::new(&parsed, payload, alg, bad_bytes)]),
            vec![Err(SigError::EcdsaFailed)]
        );
    }
}

#[test]
fn rfc10073_kat_matches_across_single_and_batch_paths() {
    let pk_bytes = hex_field(RFC10073_COMPOSITE, "pk");
    let msg = hex_field(RFC10073_COMPOSITE, "m");
    let sig_bytes = hex_field(RFC10073_COMPOSITE, "s");
    let alg = SigAlgorithm::CompositeMlDsa87EcdsaP384;

    let pk = PublicKey::from_encoded(alg, &pk_bytes).unwrap();
    let parsed = ParsedVerifyKey::from_public_key(&pk);
    let sig = Signature::new(alg, sig_bytes.clone());
    let mut scratch = VerifyScratch::new().unwrap();
    let multi_pool = VerifyWorkerPool::new(4);
    let single_pool = VerifyWorkerPool::new(1);
    let task = VerifyTask::new(&parsed, &msg, alg, &sig_bytes);

    #[cfg(feature = "mldsa-context")]
    let expected = Ok(());
    #[cfg(not(feature = "mldsa-context"))]
    let expected = Err(SigError::MlDsaFailed);

    assert_eq!(verify_signature(&pk, &msg, &sig), expected);
    assert_eq!(parsed.verify_signature(&mut scratch, &msg, &sig), expected);
    assert_eq!(
        VerifyWorkerPool::verify_one(&parsed, &msg, alg, &sig_bytes),
        expected
    );
    assert_eq!(multi_pool.verify_batch(&[task]), vec![expected.clone()]);
    assert_eq!(
        multi_pool.verify_batch(&[task, task]),
        vec![expected.clone(), expected.clone()]
    );
    assert_eq!(single_pool.verify_batch(&[task]), vec![expected]);
}

#[test]
fn concurrent_sign_and_verify_fallback_stress() {
    let kp = Arc::new(KeyPair::generate(Profile::Default).unwrap());
    let parsed = Arc::new(ParsedVerifyKey::from_public_key(kp.public()));

    let mut handles = Vec::new();
    for tid in 0..8 {
        let kp = Arc::clone(&kp);
        let parsed = Arc::clone(&parsed);
        handles.push(thread::spawn(move || {
            let mut scratch = VerifyScratch::new().unwrap();
            for iter in 0..12 {
                let payload = format!("concurrent-half-worker-{tid}-{iter}").into_bytes();
                let sig = kp.sign(&payload).unwrap();
                let alg = sig.alg();

                verify_signature(kp.public(), &payload, &sig).unwrap();
                parsed
                    .verify_signature(&mut scratch, &payload, &sig)
                    .unwrap();
                VerifyWorkerPool::verify_one(&parsed, &payload, alg, sig.bytes()).unwrap();

                // Both halves corrupted -> MlDsaFailed precedence under contention.
                let mut both_bad = sig.bytes().to_vec();
                both_bad[0] ^= 0x40;
                *both_bad.last_mut().unwrap() ^= 0x01;
                assert_eq!(
                    parsed.verify_signature_bytes(&mut scratch, &payload, alg, &both_bad),
                    Err(SigError::MlDsaFailed)
                );

                // ECDSA half only corrupted -> EcdsaFailed under contention.
                let mut ecdsa_bad = sig.bytes().to_vec();
                *ecdsa_bad.last_mut().unwrap() ^= 0x01;
                assert_eq!(
                    verify_signature(kp.public(), &payload, &Signature::new(alg, ecdsa_bad)),
                    Err(SigError::EcdsaFailed)
                );
            }
        }));
    }

    for handle in handles {
        handle.join().unwrap();
    }
}

#[test]
fn batch_verification_parity_single_and_multi_item() {
    let kp_comp = KeyPair::generate(Profile::Default).unwrap();
    let kp_strict = KeyPair::generate(Profile::Strict).unwrap();
    let pk_comp = ParsedVerifyKey::from_public_key(kp_comp.public());
    let pk_strict = ParsedVerifyKey::from_public_key(kp_strict.public());

    let p0 = b"batch-parity-0";
    let p1 = b"batch-parity-1";
    let p2 = b"batch-parity-2";
    let p3 = b"batch-parity-3";
    let p4 = b"batch-parity-4";
    let p5 = b"batch-parity-5";

    let s0 = kp_comp.sign(p0).unwrap();
    let mut s1_bad_mldsa = kp_comp.sign(p1).unwrap().bytes().to_vec();
    s1_bad_mldsa[0] ^= 0x01;
    let mut s2_bad_ecdsa = kp_comp.sign(p2).unwrap().bytes().to_vec();
    *s2_bad_ecdsa.last_mut().unwrap() ^= 0x01;
    let mut s3_both_bad = kp_comp.sign(p3).unwrap().bytes().to_vec();
    s3_both_bad[1] ^= 0x02;
    *s3_both_bad.last_mut().unwrap() ^= 0x02;
    let s4_strict = kp_strict.sign(p4).unwrap();
    let mut s5_strict_bad = kp_strict.sign(p5).unwrap().bytes().to_vec();
    s5_strict_bad[0] ^= 0x04;

    let comp_alg = kp_comp.alg();
    let strict_alg = kp_strict.alg();

    let tasks = [
        VerifyTask::new(&pk_comp, p0, comp_alg, s0.bytes()),
        VerifyTask::new(&pk_comp, p1, comp_alg, &s1_bad_mldsa),
        VerifyTask::new(&pk_comp, p2, comp_alg, &s2_bad_ecdsa),
        VerifyTask::new(&pk_comp, p3, comp_alg, &s3_both_bad),
        VerifyTask::new(&pk_strict, p4, strict_alg, s4_strict.bytes()),
        VerifyTask::new(&pk_strict, p5, strict_alg, &s5_strict_bad),
        VerifyTask::new(&pk_comp, p0, strict_alg, s0.bytes()),
        VerifyTask::new(&pk_comp, p0, comp_alg, &s0.bytes()[..16]),
    ];

    let expected = vec![
        Ok(()),
        Err(SigError::MlDsaFailed),
        Err(SigError::EcdsaFailed),
        Err(SigError::MlDsaFailed),
        Ok(()),
        Err(SigError::StrictFailed),
        Err(SigError::AlgorithmMismatch),
        Err(SigError::Malformed),
    ];

    let single_pool = VerifyWorkerPool::new(1);
    let multi_pool = VerifyWorkerPool::new(4);

    assert_eq!(single_pool.verify_batch(&tasks), expected);
    assert_eq!(multi_pool.verify_batch(&tasks), expected);

    // Every single-item batch and verify_one call must also match exactly.
    let mut scratch = VerifyScratch::new().unwrap();
    for (task, exp) in tasks.iter().zip(expected.iter()) {
        assert_eq!(single_pool.verify_batch(&[*task]), vec![exp.clone()]);
        assert_eq!(multi_pool.verify_batch(&[*task]), vec![exp.clone()]);
        assert_eq!(
            VerifyWorkerPool::verify_one(task.key, task.payload, task.alg, task.signature),
            *exp
        );
        assert_eq!(
            task.key
                .verify_signature_bytes(&mut scratch, task.payload, task.alg, task.signature),
            *exp
        );
    }
}
