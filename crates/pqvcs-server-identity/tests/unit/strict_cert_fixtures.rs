use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_identity::logkeycert_v2::{self, ROOT_ALG_HSS};
use pqvcs_server_identity::rootdigest_v2::{self, RootPurpose};
use pqvcs_server_identity::strict_hss_l1::{HSS_L1_LEAVES, HSS_L1_SIGNATURE_LEN};

use pqvcs_server_foundation::config::Profile;
use pqvcs_server_foundation::wire::WireErrorKind;
use pqvcs_server_identity::strict_cert_fixtures::{
    decode_vector, primary_certificate_fixture, strict_package_bytes,
    verify_strict_certificate_package, DecodedStrictHssVector, StrictCertFixtureError,
    StrictHssQOracle, StrictHssVector, CERTIFICATE_PAYLOAD_LEN, FINAL_Q, FIRST_Q,
    PACKAGE_INDEX_OFFSET, PACKAGE_LEN, PACKAGE_ROOT_ALGORITHM_OFFSET, PACKAGE_SIGNATURE_OFFSET,
    PRIMARY_DIGEST48_HEX, ROOT_KEY_ID_HEX, STRICT_CERT_FIXTURE_PROVENANCE, VECTOR_Q0,
    VECTOR_Q32767, VECTOR_REPLAY_Q0,
};
use pqvcs_server_identity::strict_hss_l1::{
    verify_hss_l1, HssL1ErrorKind, HSS_L1_LEVELS, HSS_L1_NSPK, HSS_L1_PUBLIC_KEY_LMS_TYPE_OFFSET,
    HSS_L1_SIGNATURE_LMS_TYPE_OFFSET, LMOTS_SHA256_N32_W8_TYPE, LMS_SHA256_M32_H15_TYPE,
};
use pqvcs_wire_test_support::wire as testenc;

fn enabled() -> ProfileSet {
    ProfileSet::singleton(Profile::Strict)
}

fn vector(v: &StrictHssVector) -> DecodedStrictHssVector {
    decode_vector(v).expect("embedded vector decodes")
}

fn primary_package(v: &StrictHssVector) -> Vec<u8> {
    let cert = primary_certificate_fixture().expect("certificate fixture");
    let vector = vector(v);
    strict_package_bytes(&cert.certificate_payload, vector.q, &vector.signature)
        .expect("fixture package encodes")
}

#[test]
fn provenance_and_boundary_vectors_verify_independently() {
    assert_eq!(
        STRICT_CERT_FIXTURE_PROVENANCE.generator_commit,
        "77688282cbfc0070f5355efeae8d2ea2f57b9168"
    );
    assert_eq!(FINAL_Q, 32_767);
    for fixture in [&VECTOR_Q0, &VECTOR_Q32767, &VECTOR_REPLAY_Q0] {
        let v = vector(fixture);
        assert_eq!(v.q, fixture.q);
        assert_eq!(
            u32::from_be_bytes(v.signature[4..8].try_into().expect("q")),
            v.q
        );
        verify_hss_l1(&v.public_key, v.digest48.as_bytes(), &v.signature)
            .expect("independent Cisco-generated signature verifies");
    }
    let q0 = vector(&VECTOR_Q0);
    let replay = vector(&VECTOR_REPLAY_Q0);
    assert_eq!(q0.public_key, replay.public_key);
    assert_eq!(q0.q, replay.q);
    assert_ne!(q0.digest48, replay.digest48);
    assert_ne!(q0.signature, replay.signature);
}

#[test]
fn exact_certificate_digest_and_package_offsets_are_independent() {
    let cert = primary_certificate_fixture().expect("certificate fixture");
    assert_eq!(cert.certificate_payload.len(), CERTIFICATE_PAYLOAD_LEN);
    let encoded = rootdigest_v2::encode(RootPurpose::LogCertificate, &cert.certificate_payload)
        .expect("fixture payload is valid purpose-1 payload");
    assert_eq!(encoded, cert.rootdigest_record);
    let decoded = rootdigest_v2::decode(&cert.rootdigest_record, Some(RootPurpose::LogCertificate))
        .expect("rootdigest decodes");
    assert_eq!(decoded.payload, cert.certificate_payload);
    assert_eq!(cert.digest48.hex(), PRIMARY_DIGEST48_HEX);

    let package = primary_package(&VECTOR_Q0);
    assert_eq!(package.len(), PACKAGE_LEN);
    assert_eq!(
        &package[4..4 + CERTIFICATE_PAYLOAD_LEN],
        cert.certificate_payload.as_slice()
    );
    assert_eq!(
        &package[PACKAGE_ROOT_ALGORITHM_OFFSET..PACKAGE_ROOT_ALGORITHM_OFFSET + ROOT_ALG_HSS.len()],
        ROOT_ALG_HSS
    );
    assert_eq!(
        &package[PACKAGE_INDEX_OFFSET..PACKAGE_INDEX_OFFSET + 4],
        FIRST_Q.to_be_bytes().as_slice()
    );
    assert_eq!(
        package[PACKAGE_SIGNATURE_OFFSET..].len(),
        HSS_L1_SIGNATURE_LEN
    );
}

#[test]
fn composed_q0_and_final_leaf_packages_verify() {
    for fixture in [&VECTOR_Q0, &VECTOR_Q32767] {
        let package = primary_package(fixture);
        let v = vector(fixture);
        let verified = verify_strict_certificate_package(&package, &v.public_key, &enabled())
            .expect("composed package verifies");
        assert_eq!(verified.q, fixture.q);
        assert_eq!(verified.digest48, v.digest48);
        assert_eq!(
            verified.root_key_id,
            fixed::<48>(ROOT_KEY_ID_HEX, "root key id").expect("root key id")
        );
    }
}

#[test]
fn raw_lms_is_not_accepted_and_no_algorithm_fallback_exists() {
    let v = vector(&VECTOR_Q0);
    assert_eq!(&v.public_key[..4], HSS_L1_LEVELS.to_be_bytes().as_slice());
    assert_eq!(&v.signature[..4], HSS_L1_NSPK.to_be_bytes().as_slice());
    assert_eq!(
        u32::from_be_bytes(
            v.public_key[HSS_L1_PUBLIC_KEY_LMS_TYPE_OFFSET..HSS_L1_PUBLIC_KEY_LMS_TYPE_OFFSET + 4]
                .try_into()
                .expect("lms")
        ),
        LMS_SHA256_M32_H15_TYPE
    );
    assert_eq!(
        u32::from_be_bytes(
            v.signature[HSS_L1_SIGNATURE_LMS_TYPE_OFFSET..HSS_L1_SIGNATURE_LMS_TYPE_OFFSET + 4]
                .try_into()
                .expect("lms")
        ),
        LMS_SHA256_M32_H15_TYPE
    );
    assert_eq!(
        u32::from_be_bytes(v.public_key[8..12].try_into().expect("ots")),
        LMOTS_SHA256_N32_W8_TYPE
    );

    let raw_lms_public = &v.public_key[4..];
    let raw_lms_signature = &v.signature[4..];
    assert_eq!(raw_lms_public.len(), 56);
    assert_eq!(raw_lms_signature.len(), 1_612);
    let err = verify_hss_l1(raw_lms_public, v.digest48.as_bytes(), raw_lms_signature)
        .expect_err("raw LMS without HSS wrappers must not fall back");
    assert_eq!(err.kind, HssL1ErrorKind::Truncated);

    let mut l2_public = v.public_key;
    l2_public[3] = 2;
    let err = verify_hss_l1(&l2_public, v.digest48.as_bytes(), &v.signature)
        .expect_err("L>1 public key rejected");
    assert_eq!(err.kind, HssL1ErrorKind::InvalidType);
    assert_eq!(err.offset, 0);
}

#[test]
fn fake_provider_output_wrong_digest_and_package_mutations_fail() {
    let v = vector(&VECTOR_Q0);
    let replay = vector(&VECTOR_REPLAY_Q0);
    let package = primary_package(&VECTOR_Q0);

    let mut corrupted = v.signature;
    let last = corrupted.len() - 1;
    corrupted[last] ^= 1;
    let err = verify_hss_l1(&v.public_key, v.digest48.as_bytes(), &corrupted)
        .expect_err("corrupted fake-provider signature rejected");
    assert_eq!(err.kind, HssL1ErrorKind::SignatureMismatch);

    let err = verify_hss_l1(&v.public_key, replay.digest48.as_bytes(), &v.signature)
        .expect_err("valid signature over wrong digest rejected");
    assert_eq!(err.kind, HssL1ErrorKind::SignatureMismatch);

    let mut trailing = package.clone();
    trailing.push(0);
    let err = verify_strict_certificate_package(&trailing, &v.public_key, &enabled())
        .expect_err("trailing byte rejected");
    assert!(
        matches!(err, StrictCertFixtureError::Wire(ref e) if e.kind == WireErrorKind::TrailingBytes)
    );

    let mut wrong_index = package.clone();
    wrong_index[PACKAGE_INDEX_OFFSET + 3] ^= 1;
    let err = verify_strict_certificate_package(&wrong_index, &v.public_key, &enabled())
        .expect_err("index/signature q mismatch rejected");
    assert!(
        matches!(err, StrictCertFixtureError::Wire(ref e) if e.kind == WireErrorKind::InvalidValue && e.field == "index")
    );

    let mut composite_alg = package.clone();
    composite_alg
        [PACKAGE_ROOT_ALGORITHM_OFFSET..PACKAGE_ROOT_ALGORITHM_OFFSET + ROOT_ALG_HSS.len()]
        .copy_from_slice(b"id-MLDSA87-ECDSA-P384-SHA512");
    let err = verify_strict_certificate_package(&composite_alg, &v.public_key, &enabled())
        .expect_err("composite algorithm on strict certificate rejected");
    assert!(
        matches!(err, StrictCertFixtureError::Wire(ref e) if e.kind == WireErrorKind::InvalidValue)
    );
}

#[test]
fn wrong_purpose_profile_confusion_and_cert_mutants_fail_decisively() {
    let cert = primary_certificate_fixture().expect("certificate fixture");
    let mut wrong_purpose = cert.rootdigest_record.clone();
    wrong_purpose[27] = 2;
    let err = rootdigest_v2::decode(&wrong_purpose, Some(RootPurpose::LogCertificate))
        .expect_err("wrong purpose rejected");
    assert_eq!(err.kind, WireErrorKind::ScopeMismatch);
    assert_eq!(err.offset, 27);

    let err = logkeycert_v2::decode(
        &cert.certificate_payload,
        &ProfileSet::singleton(Profile::Default),
    )
    .expect_err("strict-only certificate not enabled in default-only profile set");
    assert_eq!(err.kind, WireErrorKind::NotEnabled);

    let mut inactive = cert.certificate_payload.clone();
    inactive[2861..2869].copy_from_slice(&2_000u64.to_be_bytes());
    let err =
        logkeycert_v2::decode(&inactive, &enabled()).expect_err("empty validity interval rejected");
    assert_eq!(err.kind, WireErrorKind::InvalidValue);
    assert_eq!(err.field, "notAfterMs");
}

#[test]
fn q_oracle_rejects_replay_even_when_both_signatures_are_valid() {
    let q0 = vector(&VECTOR_Q0);
    let replay = vector(&VECTOR_REPLAY_Q0);
    verify_hss_l1(&q0.public_key, q0.digest48.as_bytes(), &q0.signature).expect("first valid");
    verify_hss_l1(
        &replay.public_key,
        replay.digest48.as_bytes(),
        &replay.signature,
    )
    .expect("replay valid");
    let mut oracle = StrictHssQOracle::new();
    assert_eq!(oracle.remaining(), HSS_L1_LEAVES);
    oracle
        .record_issuance(q0.q, q0.digest48)
        .expect("first leaf accepted");
    let err = oracle
        .record_issuance(replay.q, replay.digest48)
        .expect_err("cryptographically valid distinct digest still reuses q");
    assert_eq!(err, StrictCertFixtureError::QConflict);
    assert_eq!(oracle.remaining(), HSS_L1_LEAVES - 1);
    assert_eq!(oracle.issued(), 1);
    assert_eq!(oracle.burned(), 0);
    assert!(oracle.inventory_conserved());
}

#[test]
fn q_oracle_accepts_final_leaf_once_then_fails_closed() {
    let final_vector = vector(&VECTOR_Q32767);
    verify_hss_l1(
        &final_vector.public_key,
        final_vector.digest48.as_bytes(),
        &final_vector.signature,
    )
    .expect("final leaf signature valid");
    let mut oracle = StrictHssQOracle::new();
    oracle
        .record_issuance(FINAL_Q, final_vector.digest48)
        .expect("final leaf accepted");
    assert!(oracle.is_exhausted());
    assert_eq!(oracle.remaining(), 0);
    assert_eq!(oracle.issued(), 1);
    assert_eq!(oracle.burned(), FINAL_Q);
    assert!(oracle.inventory_conserved());
    let err = oracle
        .record_issuance(FIRST_Q, final_vector.digest48)
        .expect_err("post-exhaustion request fails closed");
    assert_eq!(err, StrictCertFixtureError::QExhausted);
}

#[test]
fn independent_test_encoder_package_matches_fixture_package() {
    let cert = primary_certificate_fixture().expect("certificate fixture");
    let v = vector(&VECTOR_Q0);
    let mut independent = Vec::new();
    independent.extend_from_slice(&testenc::b(&cert.certificate_payload));
    independent.extend_from_slice(&testenc::b(ROOT_ALG_HSS));
    independent.extend_from_slice(&testenc::b(&v.q.to_be_bytes()));
    independent.extend_from_slice(&testenc::b(&v.signature));
    assert_eq!(independent, primary_package(&VECTOR_Q0));
}

fn fixed<const N: usize>(hex: &str, _label: &str) -> Result<[u8; N], String> {
    let bytes = hex.as_bytes();
    if bytes.len() != N * 2 {
        return Err(format!("expected {} hex chars, got {}", N * 2, bytes.len()));
    }
    let mut out = [0u8; N];
    for (i, chunk) in bytes.as_chunks::<2>().0.iter().enumerate() {
        let s = std::str::from_utf8(chunk).map_err(|e| e.to_string())?;
        out[i] = u8::from_str_radix(s, 16).map_err(|e| e.to_string())?;
    }
    Ok(out)
}
