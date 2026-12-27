use super::{credential_target_name, decode_credential_blob, encode_utf16_nul};

#[test]
fn target_name_and_utf16_encoding() {
    let name = credential_target_name("pqvcs-sign", "prod");
    assert_eq!(name, "pqvcs-sign/prod");
    let wide = encode_utf16_nul(&name);
    assert_eq!(*wide.last().unwrap(), 0);
    assert_eq!(String::from_utf16(&wide[..wide.len() - 1]).unwrap(), name);
}

#[test]
fn decode_credential_blob_handles_utf8_and_utf16le() {
    let utf8 = decode_credential_blob(b"pqvcs-sk-v1:abc\n").unwrap();
    assert_eq!(utf8.as_str(), "pqvcs-sk-v1:abc");

    let utf16_bytes: Vec<u8> = "pqvcs-sk-v1:xyz"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let utf16 = decode_credential_blob(&utf16_bytes).unwrap();
    assert_eq!(utf16.as_str(), "pqvcs-sk-v1:xyz");

    assert!(decode_credential_blob(b"").is_err());
}

#[cfg(windows)]
#[test]
fn read_generic_credential_lazily_loads_advapi32_and_reports_missing_target() {
    let err = super::read_generic_credential(
        "pqvcs-sign-nonexistent-test-service",
        "nonexistent-account-9f2a1d7c",
    )
    .expect_err("lookup for a nonexistent Windows credential target should fail");
    assert!(
        err.raw_os_error().is_some(),
        "expected an OS error from CredReadW, got: {err:?}"
    );
}
