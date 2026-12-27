use pqvcs_server_foundation::id::Digest48;
use pqvcs_server_identity::strict_hss_l1::{LMOTS_SHA256_N32_W8_TYPE, LMS_SHA256_M32_H15_TYPE};

use pqvcs_server_hosted_lifecycle::conditional_strict_adapter::{
    strict_hss_root_key_id, Pkcs11CkmHssParameters, StrictAdapterError, PKCS11_CKM_HSS,
    PKCS11_HSS_PARAMETER_LEVELS,
};
use pqvcs_server_identity::strict_cert_fixtures::{decode_vector, VECTOR_Q0};

#[test]
fn at07_positive_exact_pkcs11_ckm_hss_mechanism_is_strict_m4() {
    let exact = Pkcs11CkmHssParameters::strict_m4();
    assert!(exact.is_strict_m4());
    assert_eq!(exact.mechanism, PKCS11_CKM_HSS);
    assert_eq!(exact.levels, 1);
    assert_eq!(exact.lm_types[0], u64::from(LMS_SHA256_M32_H15_TYPE));
    assert_eq!(exact.lmots_types[0], u64::from(LMOTS_SHA256_N32_W8_TYPE));
    assert!(exact.lm_types[1..].iter().all(|value| *value == 0));
    assert!(exact.lmots_types[1..].iter().all(|value| *value == 0));
    assert_eq!(PKCS11_CKM_HSS, 0x0000_4033);
}

#[test]
fn at07_mutant_non_exact_hss_mechanism_is_rejected_before_dispatch() {
    let exact = Pkcs11CkmHssParameters::strict_m4();
    for mutant in [
        Pkcs11CkmHssParameters {
            mechanism: 0,
            ..exact
        },
        Pkcs11CkmHssParameters { levels: 2, ..exact },
        Pkcs11CkmHssParameters {
            lm_types: [0; PKCS11_HSS_PARAMETER_LEVELS],
            ..exact
        },
        Pkcs11CkmHssParameters {
            lmots_types: [0; PKCS11_HSS_PARAMETER_LEVELS],
            ..exact
        },
    ] {
        assert!(!mutant.is_strict_m4());
    }
    let mut hidden_second_level = exact;
    hidden_second_level.lm_types[1] = u64::from(LMS_SHA256_M32_H15_TYPE);
    assert!(!hidden_second_level.is_strict_m4());
}

#[test]
fn at07_positive_strict_root_key_id_matches_independent_fixture_binding() {
    let vector = decode_vector(&VECTOR_Q0).expect("strict fixture");
    let derived = strict_hss_root_key_id(&vector.public_key).expect("root key id");
    assert_eq!(
        Digest48::from_array(derived).hex(),
        pqvcs_server_identity::strict_cert_fixtures::ROOT_KEY_ID_HEX
    );
}

#[test]
fn at07_mutant_wrong_length_or_non_strict_public_key_is_invalid() {
    assert_eq!(
        strict_hss_root_key_id(&[]),
        Err(StrictAdapterError::InvalidPublicKey)
    );
    let mut wrong = decode_vector(&VECTOR_Q0)
        .expect("strict fixture")
        .public_key;
    wrong[7] ^= 1;
    assert_eq!(
        strict_hss_root_key_id(&wrong),
        Err(StrictAdapterError::InvalidPublicKey)
    );
}
