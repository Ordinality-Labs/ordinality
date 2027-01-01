//! Regression tests for the cross-process `SignedM6Proof` disk cache.

use std::fs;

use pqvcs_server_sim_test_support::hosted::beta_scope;
use pqvcs_server_sim_test_support::m6_signed_proof::{
    build_signed_agent_proof_for_scope, scope_from_proof, POSITIVE_PROOF,
};
use pqvcs_server_sim_test_support::m6_signed_proof_cache::{
    default_alpha_proof_cache_key, distinct_proof_cache_path, load_or_build_distinct_proof_in,
    load_or_build_signed_proof_in, load_or_build_signed_proof_with_scopes_in,
    signed_proof_cache_key, signed_proof_cache_path, CachedSignedM6Proof,
};

#[test]
fn signed_proof_disk_cache_round_trips_recovers_from_corruption_and_invalidates_on_key_change() {
    let dir = crate::m6_export::TestDir::new("signed-proof-disk-cache");
    let scope = scope_from_proof([0x41; 16], POSITIVE_PROOF);
    let other_scope = scope_from_proof([0x42; 16], POSITIVE_PROOF);
    let key_a = signed_proof_cache_key(&scope, 100, 200);
    let key_b = signed_proof_cache_key(&scope, 100, 201);
    let key_other_scope = signed_proof_cache_key(&other_scope, 100, 200);
    assert_ne!(key_a, key_b);
    assert_ne!(key_a, key_other_scope);

    let (fixture_a, signer_keys_a) = build_signed_agent_proof_for_scope(&scope, 100, 200);
    let mut builds = 0usize;
    let first = load_or_build_signed_proof_in(dir.path(), &key_a, &scope, 100, 200, || {
        builds += 1;
        (fixture_a.clone(), signer_keys_a.clone())
    });
    assert_eq!(builds, 1);

    let second = load_or_build_signed_proof_in(dir.path(), &key_a, &scope, 100, 200, || {
        builds += 1;
        panic!("warm SignedM6Proof disk cache must not re-run ML-DSA-87 builder");
    });
    assert_eq!(builds, 1);
    assert_eq!(second.proof_bytes, first.proof_bytes);
    assert_eq!(second.closure_objects, first.closure_objects);
    assert_eq!(second.scope, first.scope);
    assert_eq!(second.not_before, first.not_before);
    assert_eq!(second.expiry, first.expiry);

    // Corrupt binary payload triggers rebuild and atomic overwrite.
    let path_a = signed_proof_cache_path(dir.path(), &key_a);
    fs::write(&path_a, b"corrupt-signed-proof-cache").unwrap();
    let recovered = load_or_build_signed_proof_in(dir.path(), &key_a, &scope, 100, 200, || {
        builds += 1;
        (fixture_a.clone(), signer_keys_a.clone())
    });
    assert_eq!(builds, 2);

    // Tampered closure object bytes fail SHA-384 integrity check and trigger rebuild.
    let mut raw = fs::read(&path_a).unwrap();
    let needle = &recovered.closure_objects[0].bytes;
    let pos = raw
        .windows(needle.len())
        .position(|window| window == needle.as_slice())
        .expect("closure object payload present in binary cache");
    raw[pos] ^= 0xff;
    fs::write(&path_a, &raw).unwrap();
    let after_tamper = load_or_build_signed_proof_in(dir.path(), &key_a, &scope, 100, 200, || {
        builds += 1;
        (fixture_a.clone(), signer_keys_a.clone())
    });
    assert_eq!(builds, 3);
    assert_eq!(after_tamper.closure_objects, recovered.closure_objects);

    // Trailing bytes fail binary framing check and trigger rebuild.
    let mut trailing = fs::read(&path_a).unwrap();
    trailing.push(0x00);
    fs::write(&path_a, &trailing).unwrap();
    let after_trailing =
        load_or_build_signed_proof_in(dir.path(), &key_a, &scope, 100, 200, || {
            builds += 1;
            (fixture_a.clone(), signer_keys_a.clone())
        });
    assert_eq!(builds, 4);
    assert_eq!(after_trailing.proof_bytes, recovered.proof_bytes);

    // Repaired cache entry is reused on next read.
    let reused = load_or_build_signed_proof_in(dir.path(), &key_a, &scope, 100, 200, || {
        panic!("repaired SignedM6Proof cache entry must be reused");
    });
    assert_eq!(reused.proof_bytes, after_trailing.proof_bytes);

    // Distinct cache key misses and writes a separate file.
    let _other = load_or_build_signed_proof_in(dir.path(), &key_b, &scope, 100, 201, || {
        builds += 1;
        build_signed_agent_proof_for_scope(&scope, 100, 201)
    });
    assert_eq!(builds, 5);
    assert!(signed_proof_cache_path(dir.path(), &key_b).is_file());
}

#[test]
fn signed_proof_disk_cache_persists_alpha_and_beta_scopes_and_recovers_from_corruption() {
    let dir = crate::m6_export::TestDir::new("signed-proof-alpha-beta-scopes");
    let expected_alpha = scope_from_proof([1; 16], POSITIVE_PROOF);
    let expected_beta = beta_scope(POSITIVE_PROOF);
    let key_a = default_alpha_proof_cache_key(100, 200);
    let key_b = default_alpha_proof_cache_key(100, 201);
    assert_ne!(key_a, key_b);

    let (signed_a, signer_keys_a) = build_signed_agent_proof_for_scope(&expected_alpha, 100, 200);
    let mut builds = 0usize;
    let first = load_or_build_signed_proof_with_scopes_in(dir.path(), &key_a, 100, 200, || {
        builds += 1;
        (
            CachedSignedM6Proof {
                signed: signed_a.clone(),
                alpha_scope: expected_alpha.clone(),
                beta_scope: expected_beta.clone(),
            },
            signer_keys_a.clone(),
        )
    });
    assert_eq!(builds, 1);
    assert_eq!(first.alpha_scope, expected_alpha);
    assert_eq!(first.beta_scope, expected_beta);

    let second = load_or_build_signed_proof_with_scopes_in(dir.path(), &key_a, 100, 200, || {
        builds += 1;
        panic!("warm alpha/beta scope cache must not decode POSITIVE_PROOF or rebuild");
    });
    assert_eq!(builds, 1);
    assert_eq!(second.alpha_scope, expected_alpha);
    assert_eq!(second.beta_scope, expected_beta);
    assert_eq!(second.signed.proof_bytes, first.signed.proof_bytes);
    assert_eq!(second.signed.closure_objects, first.signed.closure_objects);
    assert_eq!(second.signed.scope, expected_alpha);

    // Tampered closure object bytes fail whole-file CRC32C check and trigger rebuild.
    let path_a = signed_proof_cache_path(dir.path(), &key_a);
    let mut raw = fs::read(&path_a).unwrap();
    let needle = &first.signed.closure_objects[0].bytes;
    let pos = raw
        .windows(needle.len())
        .position(|window| window == needle.as_slice())
        .expect("closure object payload present in binary cache");
    raw[pos] ^= 0xff;
    fs::write(&path_a, &raw).unwrap();
    let recovered = load_or_build_signed_proof_with_scopes_in(dir.path(), &key_a, 100, 200, || {
        builds += 1;
        (
            CachedSignedM6Proof {
                signed: signed_a.clone(),
                alpha_scope: expected_alpha.clone(),
                beta_scope: expected_beta.clone(),
            },
            signer_keys_a.clone(),
        )
    });
    assert_eq!(builds, 2);
    assert_eq!(recovered.alpha_scope, expected_alpha);
    assert_eq!(recovered.beta_scope, expected_beta);

    // Distinct key misses and writes a separate file.
    let _other = load_or_build_signed_proof_with_scopes_in(dir.path(), &key_b, 100, 201, || {
        builds += 1;
        let (signed_b, signer_keys_b) =
            build_signed_agent_proof_for_scope(&expected_alpha, 100, 201);
        (
            CachedSignedM6Proof {
                signed: signed_b,
                alpha_scope: expected_alpha.clone(),
                beta_scope: expected_beta.clone(),
            },
            signer_keys_b,
        )
    });
    assert_eq!(builds, 3);
    assert!(signed_proof_cache_path(dir.path(), &key_b).is_file());
}

#[test]
fn distinct_proof_disk_cache_round_trips_recovers_from_corruption_and_invalidates_on_key_or_seed() {
    let dir = crate::m6_export::TestDir::new("distinct-proof-disk-cache");
    let base_key_a = default_alpha_proof_cache_key(100, 200);
    let base_key_b = default_alpha_proof_cache_key(100, 201);
    let payload_seed_1 = b"synthetic-distinct-proof-seed-1".to_vec();
    let payload_seed_2 = b"synthetic-distinct-proof-seed-2".to_vec();

    let mut builds = 0usize;
    let first = load_or_build_distinct_proof_in(dir.path(), &base_key_a, 1, || {
        builds += 1;
        payload_seed_1.clone()
    });
    assert_eq!(builds, 1);
    assert_eq!(first, payload_seed_1);

    let second = load_or_build_distinct_proof_in(dir.path(), &base_key_a, 1, || {
        builds += 1;
        panic!("warm distinct proof disk cache must not re-decode ENVELOPE");
    });
    assert_eq!(builds, 1);
    assert_eq!(second, payload_seed_1);

    // Tampered payload fails whole-file CRC32C and triggers rebuild.
    let path_a1 = distinct_proof_cache_path(dir.path(), &base_key_a, 1);
    let mut raw = fs::read(&path_a1).unwrap();
    let pos = raw
        .windows(payload_seed_1.len())
        .position(|window| window == payload_seed_1.as_slice())
        .expect("distinct proof payload present in binary cache");
    raw[pos] ^= 0xff;
    fs::write(&path_a1, &raw).unwrap();
    let after_tamper = load_or_build_distinct_proof_in(dir.path(), &base_key_a, 1, || {
        builds += 1;
        payload_seed_1.clone()
    });
    assert_eq!(builds, 2);
    assert_eq!(after_tamper, payload_seed_1);

    // Trailing byte fails integrity/framing check and triggers rebuild.
    let mut trailing = fs::read(&path_a1).unwrap();
    trailing.push(0x00);
    fs::write(&path_a1, &trailing).unwrap();
    let after_trailing = load_or_build_distinct_proof_in(dir.path(), &base_key_a, 1, || {
        builds += 1;
        payload_seed_1.clone()
    });
    assert_eq!(builds, 3);
    assert_eq!(after_trailing, payload_seed_1);

    // Distinct seed misses and writes its own file.
    let seed_2 = load_or_build_distinct_proof_in(dir.path(), &base_key_a, 2, || {
        builds += 1;
        payload_seed_2.clone()
    });
    assert_eq!(builds, 4);
    assert_eq!(seed_2, payload_seed_2);
    assert!(distinct_proof_cache_path(dir.path(), &base_key_a, 2).is_file());

    // Distinct base key misses and writes its own file.
    let other_base = load_or_build_distinct_proof_in(dir.path(), &base_key_b, 1, || {
        builds += 1;
        payload_seed_2.clone()
    });
    assert_eq!(builds, 5);
    assert_eq!(other_base, payload_seed_2);
    assert!(distinct_proof_cache_path(dir.path(), &base_key_b, 1).is_file());
}
