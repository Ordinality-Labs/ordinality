use pqvcs_server_foundation::wire::{WireError, WireErrorKind};
use pqvcs_server_ops_core::envelope_v2::NativeHash;
use pqvcs_server_ops_core::group_boundary::{crc32c, Hwm, StorageRole};

// Feature: m4-server-core, Property AT-13: native header and empty-HWM strict bytes
use pqvcs_server_ops_workflows::log_bootstrap::{
    decode_header_prefix, empty_hwm, empty_hwm_bytes, header_bytes, select_storage_role,
    NATIVE_A_HEADER, NATIVE_B_HEADER,
};

fn hex_bytes(text: &str) -> Vec<u8> {
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).expect("hex"))
        .collect()
}

fn refusal(error: WireError) -> (WireErrorKind, usize, &'static str) {
    (error.kind, error.offset, error.field)
}

#[test]
fn at13_header_golden_bytes_crcs_and_prefix_rules_are_stable() {
    assert_eq!(
        header_bytes(StorageRole::A),
        hex_bytes("50515643534c000100000000cb027352")
    );
    assert_eq!(
        header_bytes(StorageRole::B),
        hex_bytes("50515643534c4f47000001000009ebef87")
    );
    assert_eq!(crc32c(&NATIVE_A_HEADER[..12]), 0xcb02_7352);
    assert_eq!(crc32c(&NATIVE_B_HEADER[..13]), 0x09eb_ef87);
    assert_eq!(
        decode_header_prefix(&NATIVE_A_HEADER, StorageRole::A),
        Ok(())
    );
    assert_eq!(
        decode_header_prefix(&NATIVE_B_HEADER, StorageRole::B),
        Ok(())
    );
    let mut framed = NATIVE_A_HEADER.to_vec();
    framed.extend_from_slice(&[0, 0, 0, 1, b'x']);
    assert_eq!(decode_header_prefix(&framed, StorageRole::A), Ok(()));
}

#[test]
fn at13_empty_hwm_golden_crcs_and_lengths_are_stable() {
    let cases = [
        (StorageRole::A, NativeHash::Sha384, 72usize, 0xb48d_b298u32),
        (StorageRole::A, NativeHash::Sha512, 88, 0xca55_980f),
        (StorageRole::B, NativeHash::Sha384, 72, 0x730b_0c9a),
        (StorageRole::B, NativeHash::Sha512, 88, 0x2b1a_e617),
    ];
    for (role, hash, len, crc) in cases {
        let bytes = empty_hwm_bytes(role, hash).expect("valid empty hwm");
        assert_eq!(bytes.len(), len);
        assert_eq!(bytes[len - 4..], crc.to_be_bytes());
        assert_eq!(
            Hwm::decode(&bytes, role, hash).expect("decode"),
            empty_hwm(role, hash)
        );
    }
}

#[test]
fn at13_header_single_field_mutants_report_exact_refusals() {
    let good = header_bytes(StorageRole::A).to_vec();
    let refuse = |bytes: &[u8], role: StorageRole| {
        refusal(decode_header_prefix(bytes, role).expect_err("must refuse"))
    };
    let mut bad_magic = good.clone();
    bad_magic[0] = b'X';
    assert_eq!(
        refuse(&bad_magic, StorageRole::A),
        (WireErrorKind::UnknownRecord, 0, "magic")
    );
    let mut bad_version = good.clone();
    bad_version[7] = 2;
    assert_eq!(
        refuse(&bad_version, StorageRole::A),
        (WireErrorKind::InvalidValue, 7, "version")
    );
    let mut bad_flags = good.clone();
    bad_flags[8] = 1;
    assert_eq!(
        refuse(&bad_flags, StorageRole::A),
        (WireErrorKind::InvalidValue, 8, "flags")
    );
    let mut bad_crc = good;
    bad_crc[12] ^= 1;
    assert_eq!(
        refuse(&bad_crc, StorageRole::A),
        (WireErrorKind::InvalidValue, 12, "crc")
    );
    assert_eq!(
        refuse(&header_bytes(StorageRole::A)[..6], StorageRole::A),
        (WireErrorKind::Truncated, 6, "magic")
    );
    for role in [StorageRole::A, StorageRole::B] {
        assert_eq!(
            refuse(&[], role),
            (WireErrorKind::Truncated, 0, "header"),
            "empty input is a truncated prefix for {role:?}"
        );
    }
    assert_eq!(
        refuse(&header_bytes(StorageRole::A)[..10], StorageRole::A),
        (WireErrorKind::Truncated, 10, "flags")
    );
    assert_eq!(
        refuse(&header_bytes(StorageRole::A)[..14], StorageRole::A),
        (WireErrorKind::Truncated, 14, "crc")
    );
    assert_eq!(
        refuse(header_bytes(StorageRole::B), StorageRole::A),
        (WireErrorKind::ScopeMismatch, 0, "storageRole")
    );
    assert_eq!(
        refuse(header_bytes(StorageRole::A), StorageRole::B),
        (WireErrorKind::ScopeMismatch, 0, "storageRole")
    );
}

#[test]
fn at13_native_b_mutants_and_role_selection_are_exact() {
    let good = header_bytes(StorageRole::B).to_vec();
    let refuse = |bytes: &[u8], role: StorageRole| {
        refusal(decode_header_prefix(bytes, role).expect_err("must refuse"))
    };
    let mut bad_version = good.clone();
    bad_version[10] = 2;
    assert_eq!(
        refuse(&bad_version, StorageRole::B),
        (WireErrorKind::InvalidValue, 10, "version")
    );
    let mut bad_flags = good;
    bad_flags[12] = 1;
    assert_eq!(
        refuse(&bad_flags, StorageRole::B),
        (WireErrorKind::InvalidValue, 12, "flags")
    );

    assert_eq!(select_storage_role(1, 1), Ok(StorageRole::A));
    assert_eq!(select_storage_role(2, 2), Ok(StorageRole::B));
    assert_eq!(
        refusal(select_storage_role(1, 2).expect_err("cross role")),
        (WireErrorKind::ScopeMismatch, 0, "storageRole")
    );
    assert_eq!(
        refusal(select_storage_role(0, 1).expect_err("bad signed role")),
        (WireErrorKind::InvalidValue, 0, "signedStorageRole")
    );
    assert_eq!(
        refusal(select_storage_role(1, 3).expect_err("bad provisioned role")),
        (WireErrorKind::InvalidValue, 0, "provisionedStorageRole")
    );
}
