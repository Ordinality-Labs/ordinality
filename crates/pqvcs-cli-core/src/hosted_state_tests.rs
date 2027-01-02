use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::hosted_state::{
    clear_transport_credentials_path, format_utc_ms, inspect_local_hosted_state,
    parse_x509_not_after_ms, HOSTED_CREDENTIALS_FILE, HOSTED_ENROLLMENT_FILE,
    HOSTED_TRANSPORT_FILE,
};

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

fn temp_ord_dir(tag: &str) -> PathBuf {
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-hosted-state-{tag}-{}-{id}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if body.len() < 0x80 {
        out.push(body.len() as u8);
    } else {
        let len_bytes = (body.len() as u32).to_be_bytes();
        let first_nz = len_bytes.iter().position(|&b| b != 0).unwrap_or(3);
        let octets = &len_bytes[first_nz..];
        out.push(0x80 | (octets.len() as u8));
        out.extend_from_slice(octets);
    }
    out.extend_from_slice(body);
    out
}

fn minimal_x509_cert_der(
    not_before_tag: u8,
    not_before: &str,
    not_after_tag: u8,
    not_after: &str,
) -> Vec<u8> {
    let version = der_tlv(0xA0, &der_tlv(0x02, &[2]));
    let serial = der_tlv(0x02, &[1]);
    let sig_alg = der_tlv(0x30, &[]);
    let issuer = der_tlv(0x30, &[]);
    let mut validity_body = Vec::new();
    validity_body.extend_from_slice(&der_tlv(not_before_tag, not_before.as_bytes()));
    validity_body.extend_from_slice(&der_tlv(not_after_tag, not_after.as_bytes()));
    let validity = der_tlv(0x30, &validity_body);

    let mut tbs_body = Vec::new();
    tbs_body.extend_from_slice(&version);
    tbs_body.extend_from_slice(&serial);
    tbs_body.extend_from_slice(&sig_alg);
    tbs_body.extend_from_slice(&issuer);
    tbs_body.extend_from_slice(&validity);
    let tbs = der_tlv(0x30, &tbs_body);
    der_tlv(0x30, &tbs)
}

#[test]
fn parses_utctime_and_generalized_time_from_x509_der() {
    let utc_cert = minimal_x509_cert_der(0x17, "260101000000Z", 0x17, "261231235959Z");
    let exp_utc = parse_x509_not_after_ms(&utc_cert).expect("parse UTCTime");
    assert_eq!(format_utc_ms(exp_utc), "2026-12-31T23:59:59Z");

    let gen_cert = minimal_x509_cert_der(0x18, "20260101000000Z", 0x18, "20510615123045Z");
    let exp_gen = parse_x509_not_after_ms(&gen_cert).expect("parse GeneralizedTime");
    assert_eq!(format_utc_ms(exp_gen), "2051-06-15T12:30:45Z");
}

#[test]
fn inspects_credentials_expiry_permissions_and_clears_transport_path() {
    let ord_dir = temp_ord_dir("inspect");
    fs::write(
        ord_dir.join(HOSTED_ENROLLMENT_FILE),
        b"pqvcs/hosted-enrollment-pin/v2\0payload",
    )
    .unwrap();

    let creds_path = ord_dir.join(HOSTED_CREDENTIALS_FILE);
    let leaf_der = minimal_x509_cert_der(0x17, "260101000000Z", 0x17, "261231235959Z");
    let creds_text = format!(
        "schema = pqvcs/hosted-client-credentials/v1\n\
identity = alice@example.com\n\
peer_secret_hex = {}\n\
cert_chain_der_hex = {}\n\
private_key_pkcs8_der_hex = 01020304\n",
        "ab".repeat(32),
        hex::encode(&leaf_der),
    );
    fs::write(&creds_path, &creds_text).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&creds_path, fs::Permissions::from_mode(0o644)).unwrap();
    }

    let transport_text = format!(
        "schema = pqvcs/hosted-transport-profile/v1\n\
endpoint = appliance.example.com:8443\n\
service_identity = appliance.example.com\n\
ca_cert_der_hex = 3000\n\
service_leaf_digest = {}\n\
credentials_path = {}\n",
        "cd".repeat(48),
        creds_path.display()
    );
    fs::write(ord_dir.join(HOSTED_TRANSPORT_FILE), &transport_text).unwrap();

    let exp_ms = parse_x509_not_after_ms(&leaf_der).unwrap();

    // Before expiry
    let state_valid = inspect_local_hosted_state(&ord_dir, exp_ms - 1000);
    assert!(state_valid.pin.present && state_valid.pin.valid);
    assert!(state_valid.transport.present && state_valid.transport.valid);
    assert!(state_valid.credentials.present && state_valid.credentials.valid);
    assert_eq!(
        state_valid.credentials.identity.as_deref(),
        Some("alice@example.com")
    );
    assert_eq!(state_valid.credentials.expires_at_ms, Some(exp_ms));
    assert_eq!(state_valid.credentials.expired, Some(false));
    #[cfg(unix)]
    assert!(!state_valid.credentials.permissions_ok);

    // After expiry with 0600 permissions
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&creds_path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let state_expired = inspect_local_hosted_state(&ord_dir, exp_ms + 1000);
    assert_eq!(state_expired.credentials.expired, Some(true));
    assert!(state_expired.credentials.permissions_ok);

    // Clear credentials_path in transport profile
    assert!(clear_transport_credentials_path(&ord_dir).unwrap());
    assert!(!clear_transport_credentials_path(&ord_dir).unwrap());
    let updated = fs::read_to_string(ord_dir.join(HOSTED_TRANSPORT_FILE)).unwrap();
    assert!(!updated.contains("credentials_path"));
    assert!(updated.contains("endpoint = appliance.example.com:8443"));

    let _ = fs::remove_dir_all(&ord_dir);
}

#[test]
fn rejects_unknown_keys_in_transport_and_credentials_without_leaking_secrets() {
    let ord_dir = temp_ord_dir("unknown-keys");
    let secret_peer = "ab".repeat(32);
    let secret_key = "01020304";
    let creds_path = ord_dir.join(HOSTED_CREDENTIALS_FILE);
    fs::write(
        &creds_path,
        format!(
            "schema = pqvcs/hosted-client-credentials/v1\n\
identity = alice@example.com\n\
peer_secret_hex = {secret_peer}\n\
cert_chain_der_hex = 3000\n\
private_key_pkcs8_der_hex = {secret_key}\n\
injected_key = untrusted\n"
        ),
    )
    .unwrap();
    fs::write(
        ord_dir.join(HOSTED_TRANSPORT_FILE),
        format!(
            "schema = pqvcs/hosted-transport-profile/v1\n\
endpoint = appliance.example.com:8443\n\
service_identity = appliance.example.com\n\
ca_cert_der_hex = 3000\n\
service_leaf_digest = {}\n\
injected_key = untrusted\n",
            "cd".repeat(48)
        ),
    )
    .unwrap();

    let state = inspect_local_hosted_state(&ord_dir, 1_700_000_000_000);
    assert!(state.transport.present && !state.transport.valid);
    assert_eq!(
        state.transport.error.as_deref(),
        Some("hosted-transport contains unknown key")
    );
    assert!(state.credentials.present && !state.credentials.valid);
    assert_eq!(
        state.credentials.error.as_deref(),
        Some("credentials file contains unknown key")
    );
    let debug_dump = format!("{state:?}");
    assert!(!debug_dump.contains(&secret_peer));
    assert!(!debug_dump.contains(secret_key));

    let _ = fs::remove_dir_all(&ord_dir);
}
