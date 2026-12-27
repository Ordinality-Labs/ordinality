use pqvcs_kernel::crypto::jws::sha256_digest;
use pqvcs_sign::rfc3161::{
    build_timestamp_request, expect_exact_tlv, parse_generalized_time, read_expected_tlv,
    request_timestamp_https, validate_rfc3161_der, TsaHashAlg, OID_SHA256,
};

#[test]
fn generalized_time_parses_epoch_and_known_date() {
    assert_eq!(parse_generalized_time(b"19700101000000Z").unwrap(), 0);
    assert_eq!(
        parse_generalized_time(b"20260101000000Z").unwrap(),
        1_767_225_600
    );
    assert_eq!(
        parse_generalized_time(b"20260101000000.500Z").unwrap(),
        1_767_225_600
    );
    assert!(parse_generalized_time(b"20260101000000").is_err());
}

#[test]
fn minimal_garbage_sequence_is_rejected() {
    assert!(validate_rfc3161_der(&[0x30, 0x02, 0x05, 0x00]).is_err());
}

#[test]
fn build_timestamp_request_encodes_valid_der_structure() {
    let msg = b"hello rfc3161";
    let req = build_timestamp_request(msg, TsaHashAlg::Sha256, Some(&[0x80, 0x01]), true);
    let body = expect_exact_tlv(&req, 0x30).unwrap();
    let (ver, rest) = read_expected_tlv(body, 0x02).unwrap();
    assert_eq!(ver, &[1]);
    let (imprint, rest) = read_expected_tlv(rest, 0x30).unwrap();
    let (alg_id, after_alg) = read_expected_tlv(imprint, 0x30).unwrap();
    let (oid, _) = read_expected_tlv(alg_id, 0x06).unwrap();
    assert_eq!(oid, OID_SHA256);
    let (hashed, after_hash) = read_expected_tlv(after_alg, 0x04).unwrap();
    assert!(after_hash.is_empty());
    assert_eq!(hashed, sha256_digest(msg));
    let (nonce, rest) = read_expected_tlv(rest, 0x02).unwrap();
    assert_eq!(nonce, &[0x00, 0x80, 0x01]);
    let (cert_req, rest) = read_expected_tlv(rest, 0x01).unwrap();
    assert_eq!(cert_req, &[0xff]);
    assert!(rest.is_empty());
}

#[test]
fn request_timestamp_https_rejects_http_url() {
    let err = request_timestamp_https("http://tsa.example.com", b"msg", None, None)
        .expect_err("http URL must be rejected");
    assert!(err.contains("https://"));
}
